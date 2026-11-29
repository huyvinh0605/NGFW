package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

type failedDeleteSource struct{ *conntrack.FakeSource }

func (failedDeleteSource) Delete(context.Context, conntrack.Identity) error {
	return errors.New("kernel deletion denied")
}

func terminationRuntime(t *testing.T, source conntrack.Source) (*Runtime, domain.RuntimeSession, domain.RuntimeSession) {
	t.Helper()
	p, err := connectivity.Compile(domain.Config{DefaultDeny: false}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRuntime(source, p, 1, session.RuntimeLimits{MaxSessions: 8})
	r.SetGuardEnforcer(&recordingGuard{})
	r.applyRecord(runtimeRecord(801), time.Now().UTC(), conntrack.EventNew, true)
	r.applyRecord(runtimeRecord(802), time.Now().UTC(), conntrack.EventNew, true)
	items := r.Store.List()
	if len(items) != 2 {
		t.Fatalf("sessions=%d", len(items))
	}
	return r, items[0], items[1]
}

func TestTerminateRemovesExactKernelStateBeforeActiveSnapshot(t *testing.T) {
	source := conntrack.NewFakeSource(8)
	source.SetSnapshot(runtimeRecord(801))
	source.SetSnapshot(runtimeRecord(802))
	r, first, other := terminationRuntime(t, source)
	adapter := RuntimeServiceAdapter{Runtime: r}
	if err := adapter.RevokeSession(context.Background(), first.SessionID, "manual session termination"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Get(context.Background(), conntrack.Identity(first.Identity)); !errors.Is(err, conntrack.ErrFlowNotFound) {
		t.Fatalf("kernel state still present: %v", err)
	}
	if _, exists := r.Store.Get(first.SessionID); exists {
		t.Fatal("terminated session still active")
	}
	if _, err := source.Get(context.Background(), conntrack.Identity(other.Identity)); err != nil {
		t.Fatalf("unrelated kernel state deleted: %v", err)
	}
	// A queued UPDATE and DESTROY from the old incarnation must not recreate
	// the row or emit a second close after the operator action succeeds.
	r.applyEvent(conntrack.Event{Kind: conntrack.EventUpdate, Record: runtimeRecord(first.Identity.ID)})
	r.applyEvent(conntrack.Event{Kind: conntrack.EventDestroy, Record: runtimeRecord(first.Identity.ID)})
	if _, exists := r.Store.Get(first.SessionID); exists {
		t.Fatal("stale UPDATE resurrected terminated session")
	}
	events, _, _ := r.Events.Read(0, 100)
	closes := 0
	for _, event := range events {
		if event.SessionID == first.SessionID && event.Kind == domain.EventSessionClosed {
			closes++
		}
	}
	// Lifecycle publication follows Log End; this fixture has it disabled.
	if closes > 1 || r.Stats().Closed != 1 {
		t.Fatalf("duplicate close: events=%d stats=%+v", closes, r.Stats())
	}
}

func TestTerminateFailureRetainsVisibleDropSnapshot(t *testing.T) {
	source := failedDeleteSource{conntrack.NewFakeSource(8)}
	source.SetSnapshot(runtimeRecord(801))
	source.SetSnapshot(runtimeRecord(802))
	r, first, _ := terminationRuntime(t, source)
	if err := r.TerminateContext(context.Background(), first.SessionID, "manual termination"); err == nil {
		t.Fatal("reported termination success after kernel failure")
	}
	current, exists := r.Store.Get(first.SessionID)
	if !exists || !current.Revoked || current.EffectiveDecision != domain.DecisionDrop {
		t.Fatalf("failed termination lost protective guard or visible state: %+v", current)
	}
	if _, err := source.Get(context.Background(), conntrack.Identity(first.Identity)); err != nil {
		t.Fatal(err)
	}
}

func TestTerminateAlreadyAbsentKernelStateClosesStaleSnapshot(t *testing.T) {
	source := conntrack.NewFakeSource(8)
	r, first, _ := terminationRuntime(t, source)
	if err := r.TerminateContext(context.Background(), first.SessionID, "manual termination"); err != nil {
		t.Fatal(err)
	}
	if _, exists := r.Store.Get(first.SessionID); exists {
		t.Fatal("confirmed absent flow remained active")
	}
}
