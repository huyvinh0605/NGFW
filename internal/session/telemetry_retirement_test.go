package session

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
)

func TestTelemetryRetirementIdentityAndCleanup(t *testing.T) {
	s := NewRuntimeStore(RuntimeLimits{MaxSessions: 8})
	now := time.Now().UTC()
	record := testRecord()
	value, _, _ := s.Apply(record, now)
	record.TCPState = "TIME_WAIT"
	if id, retired := s.RetireClosingTelemetry(record, now); !retired || id != value.SessionID {
		t.Fatal("session not retired")
	}
	if len(s.closed) != 0 || len(s.tombstones) != 0 || len(s.byID) != 0 || len(s.byTuple) != 0 || len(s.byConntrack) != 0 || len(s.byIdentity) != 0 {
		t.Fatal("session or history/index references remained")
	}
	if _, err := s.Resolve(flow.Key{Tuple: record.OriginalTuple}); err == nil {
		t.Fatal("original tuple still resolved")
	}
	record.TCPState = ""
	record.Identity.KernelStart = 0
	s.PruneClosed(now.Add(10 * time.Minute))
	if _, _, err := s.Apply(record, now.Add(10*time.Minute)); !errors.Is(err, ErrTelemetryRetired) {
		t.Fatalf("sparse update was not suppressed: %v", err)
	}
	token := s.ObservationTokens()[0]
	s.ObserveRetirement(record.Identity)
	if s.ObservationCurrent(token) {
		t.Fatal("positive observation left an old absence token valid")
	}
	if len(s.retiredTelemetry) != 1 {
		t.Fatal("present retirement fence removed by dump")
	}
	s.ConfirmMissing(s.ObservationTokens()[0], now.Add(4*time.Second))
	if _, _, err := s.Apply(record, now.Add(5*time.Second)); !errors.Is(err, ErrTelemetryRetired) {
		t.Fatal("delayed update after a missing dump recreated a session")
	}
	s.PruneClosed(now.Add(4 * time.Second).Add(s.limits.ClosedTTL))
	if len(s.retiredTelemetry) != 0 {
		t.Fatal("absent retirement fence retained")
	}
}

func TestTelemetryRetirementSuppressesLateUpdateAfterDestroy(t *testing.T) {
	s := NewRuntimeStore(RuntimeLimits{})
	record := testRecord()
	record.TCPState = "TIME_WAIT"
	now := time.Now().UTC()
	s.RetireClosingTelemetry(record, now)
	s.Close(record.Identity, "destroy", now.Add(time.Second))
	record.TCPState = ""
	if _, _, err := s.Apply(record, now.Add(2*time.Second)); !errors.Is(err, ErrTelemetryRetired) {
		t.Fatalf("late update after DESTROY was not suppressed: %v", err)
	}
	s.PruneClosed(now.Add(time.Second).Add(s.limits.ClosedTTL))
	if len(s.retiredTelemetry) != 0 {
		t.Fatal("DESTROY fence did not expire")
	}
}

func TestTelemetryRetirementDoesNotRemoveGuardedSessions(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		s := NewRuntimeStore(RuntimeLimits{})
		record := testRecord()
		value, _, _ := s.Apply(record, time.Now().UTC())
		if guarded {
			s.byID[value.SessionID].Inspection = &domain.SessionInspection{Enforcement: domain.EnforcementResult{Status: domain.EnforcementApplied}}
		} else {
			_, _ = s.MarkRevoked(value.SessionID, 1, "manual revoke")
		}
		record.TCPState = "TIME_WAIT"
		if _, retired := s.RetireClosingTelemetry(record, time.Now().UTC()); retired {
			t.Fatal("guard/revocation cleanup was bypassed")
		}
		if _, closed := s.Close(record.Identity, "destroy", time.Now().UTC()); !closed {
			t.Fatal("normal cleanup did not remain available")
		}
	}
}

func TestTelemetryRetirementAllowsReusedIdentity(t *testing.T) {
	s := NewRuntimeStore(RuntimeLimits{})
	record := testRecord()
	record.TCPState = "TIME_WAIT"
	if _, ok := s.RetireClosingTelemetry(record, time.Now().UTC()); !ok {
		t.Fatal("retirement failed")
	}
	old := record.Identity
	record.Identity.KernelStart++
	record.TCPState = "ESTABLISHED"
	value, created, err := s.Apply(record, time.Now().UTC())
	if err != nil || !created {
		t.Fatalf("new incarnation rejected: %v", err)
	}
	s.Close(old, "late old destroy", time.Now().UTC())
	if _, ok := s.Get(value.SessionID); !ok {
		t.Fatal("old destroy removed the new incarnation")
	}
}

func TestTelemetryRetirementIsBoundedAndConservative(t *testing.T) {
	s := NewRuntimeStore(RuntimeLimits{MaxSessions: 8, MaxClosed: 1})
	record := testRecord()
	record.TCPState = "TIME_WAIT"
	s.RetireClosingTelemetry(record, time.Now().UTC())
	record.Identity.ID++
	value, _, err := s.Apply(record, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, retired := s.RetireClosingTelemetry(record, time.Now().UTC()); retired || len(s.retiredTelemetry) != 1 {
		t.Fatal("retirement capacity was not enforced")
	}
	if _, ok := s.Get(value.SessionID); !ok {
		t.Fatal("session was forgotten without a suppression fence")
	}
}

func TestTelemetryRetirementConcurrentAccess(t *testing.T) {
	s := NewRuntimeStore(RuntimeLimits{MaxSessions: 32})
	var workers sync.WaitGroup
	for n := 0; n < 8; n++ {
		workers.Add(1)
		go func(n int) {
			defer workers.Done()
			record := testRecord()
			record.Identity.ID += uint32(n)
			for j := 0; j < 50; j++ {
				record.TCPState = "ESTABLISHED"
				s.Apply(record, time.Now().UTC())
				record.TCPState = "TIME_WAIT"
				s.RetireClosingTelemetry(record, time.Now().UTC())
				s.Query(SessionFilter{}, Page{})
			}
		}(n)
	}
	workers.Wait()
	if len(s.retiredTelemetry) > 8 {
		t.Fatal("retirements grew beyond the tested identities")
	}
}
