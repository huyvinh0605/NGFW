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

type pausedDumpSource struct {
	*conntrack.FakeSource
	started, release chan struct{}
	stale            conntrack.Record
}

func (s *pausedDumpSource) Dump(ctx context.Context, limits conntrack.DumpLimits, visit func(conntrack.Record) error) (conntrack.DumpResult, error) {
	close(s.started)
	select {
	case <-ctx.Done():
		return conntrack.DumpResult{}, ctx.Err()
	case <-s.release:
	}
	return conntrack.DumpResult{Records: 1, Complete: true}, visit(s.stale)
}

func TestM2EventsRunDuringInitialDump(t *testing.T) {
	old := runtimeRecord(201)
	source := &pausedDumpSource{FakeSource: conntrack.NewFakeSource(4), started: make(chan struct{}), release: make(chan struct{}), stale: old}
	r := NewRuntime(source, connectivity.Program{Generation: 1}, 1, session.RuntimeLimits{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- r.Start(ctx) }()
	defer r.Stop()
	select {
	case <-source.started:
	case <-ctx.Done():
		t.Fatal("dump never started")
	}
	if err := source.Emit(conntrack.Event{Kind: conntrack.EventDestroy, Record: old}); err != nil {
		t.Fatal(err)
	}
	newFlow := runtimeRecord(202)
	if err := source.Emit(conntrack.Event{Kind: conntrack.EventNew, Record: newFlow}); err != nil {
		t.Fatal(err)
	}
	if err := r.runResyncCommand(ctx, func() {}); err != nil {
		t.Fatal(err)
	}
	items := r.Store.List()
	if len(items) != 1 || items[0].Identity.ID != newFlow.Identity.ID {
		t.Fatalf("live flow not applied while dump paused: %v", items)
	}
	close(source.release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	items = r.Store.List()
	if len(items) != 1 || items[0].Identity.ID != newFlow.Identity.ID {
		t.Fatalf("late dump resurrected destroyed flow: %v", items)
	}
}

func TestM2ResyncAbsenceRequiresExactKernelVerification(t *testing.T) {
	for _, tc := range []struct {
		name       string
		probeError error
		mismatch   bool
		closed     bool
	}{
		{name: "present"},
		{name: "absent", probeError: conntrack.ErrFlowNotFound, closed: true},
		{name: "unavailable", probeError: errors.New("unavailable")},
		{name: "reused", mismatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := conntrack.NewFakeSource(4)
			record := runtimeRecord(203)
			source := &queryGetSource{Source: fake, get: func(context.Context, conntrack.Identity) (conntrack.Record, error) {
				value := record
				if tc.mismatch {
					value.Identity.KernelStart++
				}
				return value, tc.probeError
			}}
			r := NewRuntime(source, connectivity.Program{Generation: 1}, 1, session.RuntimeLimits{})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
			if err := r.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer r.Stop()
			if len(r.Store.List()) != 1 {
				t.Fatal("dump absence closed a flow before its probe")
			}
			r.missingMu.Lock()
			if len(r.missing) != 1 {
				r.missingMu.Unlock()
				t.Fatal("missing flow was not queued")
			}
			token, loss, generation, topology := r.missing[0], r.missingLoss, r.missingGeneration, r.missingTopology
			r.missingMu.Unlock()
			r.verifyMissing(ctx, token, loss, generation, topology)
			items := r.Store.List()
			if (len(items) == 0) != tc.closed {
				t.Fatalf("incorrect closure: got %d active", len(items))
			}
			if tc.mismatch && items[0].Quality.TrackingStatus != domain.TrackingAmbiguous {
				t.Fatalf("conflicting identity left status %s", items[0].Quality.TrackingStatus)
			}
			if !tc.closed && tc.probeError != nil && items[0].Quality.TrackingStatus != domain.TrackingStale {
				t.Fatalf("failed verification left status %s", items[0].Quality.TrackingStatus)
			}
		})
	}
}
