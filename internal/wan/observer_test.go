package wan

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/wan/health"
)

type routingFunc func(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error)

func (f routingFunc) Status(ctx context.Context, q domain.RoutingQuery) (domain.RoutingStatus, error) {
	return f(ctx, q)
}

func routingFixture(c domain.Config, g ns.Generation, clock *testClock) domain.RoutingStatus {
	s := domain.RoutingStatus{Subsystem: domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: true, State: "HEALTHY"}}
	for _, n := range c.NetworkServices.Routing.BGP.Neighbors {
		s.BGPNeighbors = append(s.BGPNeighbors, domain.BGPNeighborStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: n.ID, Generation: uint64(g), ObservedAt: clock.Now()}, InterfaceID: n.InterfaceID, Address: n.Address, State: "Established"})
		s.BFD = append(s.BFD, domain.BFDPeerStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: n.ID + "/bfd", Generation: uint64(g), ObservedAt: clock.Now()}, InterfaceID: n.InterfaceID, Address: n.Address, LocalAddress: n.UpdateSource, State: "UP"})
	}
	return s
}

func observerFixture(t *testing.T, probe func(context.Context, health.ProbeTarget) health.ProbeResult) (*Observer, domain.Config, *testClock, *resources.KernelSnapshot) {
	t.Helper()
	c, clock, k := wanFixture(), newClock(), kernelFixture()
	c.NetworkServices.WAN.HealthChecks = []domain.WANHealthCheck{{PathID: "pathA", Address: "203.0.113.10", Port: 443}}
	o, e := NewObserver(ObserverOptions{Clock: clock, Kernel: kernelFunc(func(ctx context.Context) (resources.KernelSnapshot, error) { return k, ctx.Err() }), Routing: routingFunc(func(ctx context.Context, q domain.RoutingQuery) (domain.RoutingStatus, error) {
		return routingFixture(c, 7, clock), ctx.Err()
	}), Probe: probe, VerifyECMP: func(context.Context, domain.Config, ns.Generation) error { return nil }})
	if e != nil {
		t.Fatal(e)
	}
	if e := o.Configure(c, 7); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(o.Close)
	return o, c, clock, &k
}

func TestWANProbeDebouncesWithoutChangingKernelSelection(t *testing.T) {
	var calls atomic.Int32
	o, c, clock, k := observerFixture(t, func(_ context.Context, target health.ProbeTarget) health.ProbeResult {
		calls.Add(1)
		if target.Interface != "uplinkA" || target.Source.String() != "192.0.2.2" {
			t.Error(target)
		}
		return health.ProbeResult{State: "DOWN", Reason: "PROBE_TIMEOUT"}
	})
	observe := func() domain.WANStatus {
		t.Helper()
		s, e := o.Observe(context.Background(), *c.NetworkServices.WAN)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	first := observe()
	if !first.Paths[0].Selected || !first.Paths[0].SelectionKnown || first.Paths[0].ProbeState != "UNKNOWN" {
		t.Fatal(first)
	}
	observe()
	if calls.Load() != 1 {
		t.Fatal("polling bypassed interval", calls.Load())
	}
	for j := 0; j < 2; j++ {
		clock.advance(4 * time.Second)
		observe()
	}
	last := observe()
	if !last.Paths[0].Selected || last.Paths[0].ProbeState != "DOWN" || last.Paths[0].Failures != 3 || last.Paths[0].ConsecutiveFailures != 3 {
		t.Fatal(last)
	}
	if last.Subsystem.State != "DEGRADED" || !last.Subsystem.Operational {
		t.Fatal("diagnostic failure confused with loss of routed path", last.Subsystem)
	}
	if len(k.Routes[0].NextHops) != 2 {
		t.Fatal("probe mutated routing")
	}
	// Caller mutation must not corrupt the bounded previous-state cache.
	last.Paths[0].SelectedPrefixes[0] = "forged"
	if observe().Paths[0].SelectedPrefixes[0] != "203.0.113.0/24" {
		t.Fatal("mutable cache escaped")
	}
}

func TestWANUnsupportedProbeStopsUntilNewGeneration(t *testing.T) {
	var calls atomic.Int32
	o, c, clock, _ := observerFixture(t, func(context.Context, health.ProbeTarget) health.ProbeResult {
		calls.Add(1)
		return health.ProbeResult{State: "UNKNOWN", Reason: "M5_CAPABILITY_UNSUPPORTED"}
	})
	for j := 0; j < 3; j++ {
		s, e := o.Observe(context.Background(), *c.NetworkServices.WAN)
		if e != nil || s.Paths[0].ProbeReason != "M5_CAPABILITY_UNSUPPORTED" || s.Paths[0].Failures != 0 {
			t.Fatal(s, e)
		}
		clock.advance(4 * time.Second)
	}
	if calls.Load() != 1 {
		t.Fatal("repeated unsupported bind", calls.Load())
	}
	if e := o.Configure(c, 8); e != nil {
		t.Fatal(e)
	}
	if _, e := o.Observe(context.Background(), *c.NetworkServices.WAN); e != nil {
		t.Fatal(e)
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}

func TestWANRejectsStaleRoutingAndUnexpectedFIB(t *testing.T) {
	for _, kind := range []string{"stale", "foreign", "ambiguous", "more-specific", "dead-hop", "duplicate-peer", "no-route", "missing-source"} {
		t.Run(kind, func(t *testing.T) {
			var calls atomic.Int32
			o, c, clock, k := observerFixture(t, func(context.Context, health.ProbeTarget) health.ProbeResult {
				calls.Add(1)
				return health.ProbeResult{State: "UP"}
			})
			switch kind {
			case "stale":
				o.opts.Routing = routingFunc(func(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error) {
					r := routingFixture(c, 6, clock)
					return r, nil
				})
			case "foreign":
				k.Routes[0].Protocol = 4
			case "ambiguous":
				k.Routes = append(k.Routes, k.Routes[0])
			case "more-specific":
				k.Routes = append(k.Routes, resources.Route{Key: resources.RouteKey{Family: 4, Table: 254, Prefix: "203.0.113.10/32", Type: 6}, Protocol: 4})
			case "dead-hop":
				k.Routes[0].NextHops[0].Flags = []string{"dead"}
			case "duplicate-peer":
				o.opts.Routing = routingFunc(func(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error) {
					r := routingFixture(c, 7, clock)
					r.BGPNeighbors = append(r.BGPNeighbors, r.BGPNeighbors[0])
					return r, nil
				})
			case "no-route":
				k.Routes = nil
			case "missing-source":
				k.Addresses = nil
			}
			s, e := o.Observe(context.Background(), *c.NetworkServices.WAN)
			if e != nil {
				t.Fatal(e)
			}
			if s.Subsystem.Operational {
				t.Fatal("unknown/absent route shown operational", s)
			}
			if kind == "foreign" || kind == "ambiguous" || kind == "more-specific" || kind == "dead-hop" {
				if s.Paths[0].SelectionKnown {
					t.Fatal(s)
				}
			}
			if kind == "no-route" && (!s.Paths[0].SelectionKnown || s.Paths[0].Selected) {
				t.Fatal(s)
			}
			if kind == "missing-source" && calls.Load() != 0 {
				t.Fatal("unverified source probe", s)
			}
		})
	}
}

func TestWANDoesNotClaimAppliedECMPWithoutLeaseProof(t *testing.T) {
	o, c, _, _ := observerFixture(t, func(context.Context, health.ProbeTarget) health.ProbeResult { return health.ProbeResult{State: "UP"} })
	o.opts.VerifyECMP = nil
	s, e := o.Observe(context.Background(), *c.NetworkServices.WAN)
	if e != nil || s.Subsystem.Applied || s.Subsystem.ReasonCode != "ECMP_LEASE_UNVERIFIED" || !s.Paths[0].Selected {
		t.Fatal(s, e)
	}
}

func TestWANGenerationChangeCancelsProbeAndDropsLateResult(t *testing.T) {
	started := make(chan struct{})
	o, c, _, _ := observerFixture(t, func(ctx context.Context, _ health.ProbeTarget) health.ProbeResult {
		close(started)
		<-ctx.Done()
		return health.ProbeResult{State: "UP"}
	})
	done := make(chan error, 1)
	go func() { _, e := o.Observe(context.Background(), *c.NetworkServices.WAN); done <- e }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	if e := o.Configure(c, 8); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("old probe leaked")
	}
	if len(o.active.probes) != 0 {
		t.Fatal("old result entered new generation")
	}
}

func TestWANDisabledNoObservationAndSnapshotIsolation(t *testing.T) {
	var calls atomic.Int32
	o, c, _, _ := observerFixture(t, func(context.Context, health.ProbeTarget) health.ProbeResult {
		calls.Add(1)
		return health.ProbeResult{State: "UP"}
	})
	c.NetworkServices.WAN.HealthChecks[0].Port = 8443
	if _, e := o.Observe(context.Background(), *c.NetworkServices.WAN); e == nil {
		t.Fatal("caller mutation changed Running")
	}
	c.NetworkServices.WAN.Enabled = false
	if e := o.Configure(c, 8); e != nil {
		t.Fatal(e)
	}
	o.opts.Kernel = kernelFunc(func(context.Context) (resources.KernelSnapshot, error) {
		t.Fatal("disabled kernel observer")
		return resources.KernelSnapshot{}, nil
	})
	o.opts.Routing = routingFunc(func(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error) {
		t.Fatal("disabled routing observer")
		return domain.RoutingStatus{}, nil
	})
	s, e := o.Observe(context.Background(), *c.NetworkServices.WAN)
	if e != nil || s.Subsystem.State != "DISABLED" || calls.Load() != 0 {
		t.Fatal(s, e)
	}
}
