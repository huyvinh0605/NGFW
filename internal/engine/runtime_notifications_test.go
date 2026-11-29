package engine

import (
	"context"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestCounterUpdatesRefreshCanonicalSessionWithoutRetainedNotifications(t *testing.T) {
	r := trackingRuntime(t, nil)
	record := trackingRecord("192.168.100.254", "192.168.100.1", 5173, 81)
	record.Presence.Counters = true
	r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
	before := r.Store.List()[0]
	_, _, firstSequence := r.Events.Read(0, 200)
	for n := uint64(1); n <= 500; n++ {
		record.PacketsOriginal, record.BytesOriginal = n, n*1000
		record.PacketsReply, record.BytesReply = n, n*2000
		record.TCPState = "ESTABLISHED"
		r.applyRecord(record, time.Now().UTC(), conntrack.EventUpdate, true)
	}
	current, ok := r.Store.Get(before.SessionID)
	if !ok || current.BytesOriginal != 500000 || current.BytesReply != 1000000 || current.State != domain.SessionEstablished || current.Revision <= before.Revision {
		t.Fatalf("canonical session stopped updating: %+v", current)
	}
	updates, _, _ := r.Events.Read(firstSequence, 200)
	if len(updates) != 0 {
		t.Fatalf("routine updates retained %d events: %+v", len(updates), updates)
	}
	r.applyEvent(conntrack.Event{Kind: conntrack.EventDestroy, Record: record, Received: time.Now().UTC()})
	closed, _, _ := r.Events.Read(firstSequence, 200)
	if len(closed) != 0 || len(r.Store.List()) != 0 {
		t.Fatalf("ordinary management close retained notifications or session: %+v", closed)
	}
}

func TestLocalLifecycleStaysQuietWithInspectionAndPrivateWatch(t *testing.T) {
	for _, record := range []conntrack.Record{
		trackingRecord("192.168.100.254", "192.168.100.1", 5173, 91),
		trackingRecord("192.168.10.1", "192.168.10.10", 443, 92),
	} {
		r := trackingRuntime(t, nil)
		ir := NewInspectionRuntime(r, domain.InspectionLimits{}, nil)
		r.SetInspectionRuntime(ir)
		now := time.Now().UTC()
		record.Presence.Counters = true
		r.applyRecord(record, now, conntrack.EventNew, true)
		ir.handleSessionChanged(<-ir.sessionQueue)
		current := r.Store.List()[0]
		if current.Inspection == nil || current.Inspection.Mode != domain.InspectionModeOff || current.CacheState != domain.CacheNotEvaluated {
			t.Fatalf("quiet snapshot lost OFF/unavailable state: %+v", current)
		}
		if _, err := r.sessionUpdates.Read(current, 0, now); err != nil {
			t.Fatal(err)
		}
		record.BytesOriginal, record.PacketsOriginal = 2000, 2
		r.applyRecord(record, now.Add(time.Second), conntrack.EventUpdate, true)
		current, _ = r.Store.Get(current.SessionID)
		page, err := r.sessionUpdates.Read(current, 0, now.Add(2*time.Second))
		if err != nil || len(page.Items) != 1 || page.Items[0].Changes["bytes_original"] != "2000" {
			t.Fatalf("private watch stopped when global feed went quiet: %+v %v", page, err)
		}
		program := r.CurrentProgram()
		if err := r.Activate(program, 2, "test commit"); err != nil {
			t.Fatal(err)
		}
		for len(ir.sessionQueue) > 0 {
			ir.handleSessionChanged(<-ir.sessionQueue)
		}
		r.applyEvent(conntrack.Event{Kind: conntrack.EventDestroy, Record: record})
		events, _, _ := r.Events.Read(0, 200)
		if len(events) != 0 || len(r.Store.List()) != 0 {
			t.Fatalf("local create/update/reselection/close retained noise: %+v", events)
		}
	}
}

func TestForwardConnectionLifecycleUsesPolicyLoggingFlags(t *testing.T) {
	for _, start := range []bool{false, true} {
		for _, end := range []bool{false, true} {
			r := trackingRuntime(t, nil)
			p, err := connectivity.Compile(domain.Config{Policies: []domain.SecurityPolicy{
				{ID: "web", Enabled: true, Action: domain.DecisionAllow, LogStart: start, LogEnd: end},
			}}, 1)
			if err != nil {
				t.Fatal(err)
			}
			r.program = p.Clone()
			ir := NewInspectionRuntime(r, domain.InspectionLimits{}, nil)
			r.SetInspectionRuntime(ir)
			record := trackingRecord("192.168.10.10", "10.20.0.10", 443, 93)
			r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
			ir.handleSessionChanged(<-ir.sessionQueue)
			value := r.Store.List()[0]
			if value.MatchedPolicyID != "web" || value.Decision != domain.DecisionAllow {
				t.Fatalf("logging changed evaluation: %+v", value)
			}
			r.applyEvent(conntrack.Event{Kind: conntrack.EventDestroy, Record: record})
			events, _, _ := r.Events.Read(0, 200)
			counts := map[domain.RuntimeEventKind]int{}
			for _, e := range events {
				counts[e.Kind]++
			}
			wantStart, wantEnd := 0, 0
			if start {
				wantStart = 1
			}
			if end {
				wantEnd = 1
			}
			if counts[domain.EventSessionCreated] != wantStart || counts[domain.EventDecisionChanged] != wantStart || counts[domain.EventSessionClosed] != wantEnd || len(events) != 2*wantStart+wantEnd {
				t.Fatalf("start=%v end=%v notifications=%+v", start, end, events)
			}
		}
	}
}

func TestQuietPolicyStillPublishesBlockAndRevoke(t *testing.T) {
	r := trackingRuntime(t, nil)
	r.program.DefaultDeny = true
	record := trackingRecord("192.168.10.10", "10.20.0.10", 443, 94)
	r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
	value := r.Store.List()[0]
	// Repeated evaluation of the same DROP is quiet; explicit source-block
	// override and revoke must remain visible even when the action was DROP.
	r.Evaluate(value.SessionID)
	if err := r.AddTemporaryBlock(domain.TemporaryBlock{ID: "test", Indicator: record.OriginalTuple.SrcIP.String(), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Evaluate(value.SessionID); err != nil {
		t.Fatal(err)
	}
	if err := r.RevokeContext(context.Background(), value.SessionID, "manual revoke"); err != nil {
		t.Fatal(err)
	}
	events, _, _ := r.Events.Read(0, 200)
	found := map[string]bool{}
	for _, event := range events {
		if event.Kind == domain.EventDecisionChanged || event.Kind == domain.EventSessionInvalidated && event.Reason == "manual revoke" {
			found[event.Reason] = true
		}
	}
	for _, reason := range []string{"default deny", "temporary block overrides cached allow", "revoked", "manual revoke"} {
		if !found[reason] {
			t.Fatalf("lost important event %q: %+v", reason, events)
		}
	}
}

func TestInspectionOffRetainsMeaningfulProtectionTransitions(t *testing.T) {
	for _, previous := range []domain.SessionInspection{
		{Mode: domain.InspectionModeIDS, State: domain.InspectionStateInspecting},
		{Mode: domain.InspectionModeIPS, State: domain.InspectionStateInspecting},
		{Mode: domain.InspectionModeOff, State: domain.InspectionStateDegraded},
		{Mode: domain.InspectionModeOff, State: domain.InspectionStateError},
	} {
		r := trackingRuntime(t, nil)
		record := trackingRecord("192.168.10.10", "10.20.0.10", 443, 95)
		r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
		value := r.Store.List()[0]
		previous.Generation = 1
		if _, err := r.Store.UpdateInspection(value.SessionID, value.Identity, 1, 0, previous); err != nil {
			t.Fatal(err)
		}
		if err := r.Activate(r.CurrentProgram(), 2, "test protection reselection"); err != nil {
			t.Fatal(err)
		}
		_, _, seq := r.Events.Read(0, 200)
		ir := NewInspectionRuntime(r, domain.InspectionLimits{}, nil)
		ir.OnSessionChanged(value)
		ir.handleSessionChanged(<-ir.sessionQueue)
		events, _, _ := r.Events.Read(seq, 200)
		if len(events) != 1 || events[0].Kind != domain.EventInspectionStateChanged {
			t.Fatalf("lost protection transition from %+v: %+v", previous, events)
		}
	}
}
