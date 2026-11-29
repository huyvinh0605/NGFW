package engine

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
	"github.com/kltngfw/ngfw/internal/routing"
	"github.com/kltngfw/ngfw/internal/wan"
)

type routingObservedBackend struct {
	activationBackend
	result domain.RoutingStatus
	calls  int
	drift  bool
}

func (b *routingObservedBackend) Status(ctx context.Context, q domain.RoutingQuery) (domain.RoutingStatus, error) {
	b.calls++
	if domain.NetworkStatusPeerView(q.View) {
		return domain.RoutingStatus{Generation: b.result.Generation, Subsystem: b.result.Subsystem}, ctx.Err()
	}
	return b.result, ctx.Err()
}
func (b *routingObservedBackend) VerifyActive(ctx context.Context, _ ns.Snapshot) error {
	b.calls++
	if b.drift {
		b.drift = false
		return &ns.AdapterError{Code: "M5_VERIFY_FAILED"}
	}
	return ctx.Err()
}

func TestRoutingCollectorPublishesBoundedViewsAndReadsAreCached(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	if e := r.coordinator.Finalize(context.Background(), r.target, 7); e != nil {
		t.Fatal(e)
	}
	b := &routingObservedBackend{activationBackend: activationBackend{r}, result: domain.RoutingStatus{Generation: 7, Subsystem: domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: true, State: "HEALTHY"},
		Interfaces: []domain.OSPFInterfaceStatus{{NetworkStatusRecord: domain.NetworkStatusRecord{ID: "wan", Generation: 7, ObservedAt: r.clock.Now()}, InterfaceID: "wan", Area: "0.0.0.0", State: "Point-To-Point"}}}}
	r.coordinator.deps.Routing = func(context.Context) (routing.RoutingBackend, error) { return b, nil }
	cache, _ := status.New(&r.clock)
	s, e := r.coordinator.CollectRouting(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if e = cache.Publish(s); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 20; i++ {
		p, e := cache.Status(context.Background(), domain.NetworkStatusQuery{Subsystem: "routing", View: "ospf-interfaces"})
		if e != nil || len(p.Items) != 1 || p.Status.State != "READY" {
			t.Fatal(p, e)
		}
	}
	if b.calls != 1 {
		t.Fatal("HTTP cache reads invoked native status", b.calls)
	}
	r.clock.ticks += int64(11 * time.Second)
	p, e := cache.Status(context.Background(), domain.NetworkStatusQuery{Subsystem: "routing", View: "ospf-interfaces"})
	if e != nil || p.Status.State != "UNKNOWN" || !p.Items[0].OSPFInterface.Stale {
		t.Fatal("stale data reported ready", p, e)
	}
}

func TestRoutingCollectorDoesNotWaitBehindActivation(t *testing.T) {
	r := newActivationRig(t)
	r.running, r.generation = r.target, 7
	r.coordinator.mu.Lock()
	start := time.Now()
	s, e := r.coordinator.CollectRouting(context.Background())
	r.coordinator.mu.Unlock()
	var coded interface{ ErrorCode() string }
	if !errors.As(e, &coded) || coded.ErrorCode() != "M5_STATUS_BUSY" || time.Since(start) > 100*time.Millisecond || len(s.Views) != 0 {
		t.Fatal(s, e)
	}
}

func TestRoutingReconcileWaitsForTransientWorkerContention(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	if e := r.coordinator.Finalize(context.Background(), r.target, 7); e != nil {
		t.Fatal(e)
	}
	b := &routingObservedBackend{activationBackend: activationBackend{r}}
	r.coordinator.deps.Routing = func(context.Context) (routing.RoutingBackend, error) { return b, nil }
	r.coordinator.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- r.coordinator.ReconcileRouting(context.Background()) }()
	select {
	case err := <-done:
		r.coordinator.mu.Unlock()
		t.Fatalf("reconcile skipped a busy worker: %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	r.coordinator.mu.Unlock()
	select {
	case err := <-done:
		if err != nil || b.calls != 1 {
			t.Fatal("drift check did not resume", b.calls, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reconcile did not resume after the worker released its lock")
	}
}

func TestRoutingReconcileBusyWaitIsCancellable(t *testing.T) {
	r := newActivationRig(t)
	r.running, r.generation = r.target, 7
	r.coordinator.mu.Lock()
	defer r.coordinator.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := r.coordinator.ReconcileRouting(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal("busy reconcile ignored cancellation", err)
	}
}

func TestRoutingCollectorFencesWrongGeneration(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	if e := r.coordinator.Finalize(context.Background(), r.target, 7); e != nil {
		t.Fatal(e)
	}
	b := &routingObservedBackend{activationBackend: activationBackend{r}, result: domain.RoutingStatus{Generation: 6, Subsystem: domain.SubsystemStatus{State: "HEALTHY", Operational: true}}}
	r.coordinator.deps.Routing = func(context.Context) (routing.RoutingBackend, error) { return b, nil }
	s, e := r.coordinator.CollectRouting(context.Background())
	if e != nil || s.Views[0].Status.State != "UNKNOWN" || s.Views[0].Status.Operational {
		t.Fatal(s, e)
	}
}

type wanKernelFixture struct{ snapshot resources.KernelSnapshot }

func (k *wanKernelFixture) Observe(ctx context.Context) (resources.KernelSnapshot, error) {
	return k.snapshot, ctx.Err()
}

func configureTestWAN(r *activationRig) *domain.NetworkServicesConfig {
	r.target.Interfaces = append(r.target.Interfaces, domain.Interface{ID: "wan2", SystemName: "wan1", ZoneID: "wan", AdminState: true, Mode: domain.InterfaceL3, IPv4Addresses: []string{"198.51.100.2/30"}})
	n := r.target.NetworkServices
	n.Routing.OSPF = nil
	n.Routing.BFD = domain.BFDConfig{Enabled: true, Profiles: []domain.BFDProfile{{ID: "fast", TransmitMS: 300, ReceiveMS: 300, Multiplier: 3}}}
	n.Routing.Policy = domain.RoutePolicy{
		PrefixLists: []domain.PrefixList{{ID: "remote", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "203.0.113.0/24"}}}},
		RouteMaps: []domain.RouteMap{
			{ID: "import", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "remote"}}},
			{ID: "export", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "DENY"}}},
		},
	}
	af := domain.BGPAddressFamily{Family: "IPV4_UNICAST", ImportRouteMap: "import", ExportRouteMap: "export"}
	n.Routing.BGP = &domain.BGPConfig{Enabled: true, LocalASN: 65000, Neighbors: []domain.BGPNeighbor{
		{ID: "primary", Address: "192.0.2.1", RemoteASN: 65001, InterfaceID: "wan", UpdateSource: "192.0.2.2", BFDProfileID: "fast", AF: af},
		{ID: "backup", Address: "198.51.100.1", RemoteASN: 65002, InterfaceID: "wan2", UpdateSource: "198.51.100.2", BFDProfileID: "fast", AF: af},
	}}
	n.WAN = &domain.WANMultiLinkConfig{Enabled: true, Mode: "FRR_FAILOVER", Prefixes: []string{"203.0.113.0/24"}, Paths: []domain.WANPath{
		{ID: "primary", InterfaceID: "wan", NeighborID: "primary"},
		{ID: "backup", InterfaceID: "wan2", NeighborID: "backup"},
	}}
	return n
}

func TestWANFailoverActivationAndCachedFIBSelection(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	n := configureTestWAN(r)
	if e := r.coordinator.Prepare(ctx, r.target, 7); e == nil {
		t.Fatal("WAN accepted without an installed observer")
	}
	kernel := &wanKernelFixture{snapshot: resources.KernelSnapshot{
		Links:     []resources.Link{{Index: 11, Name: "wan0", Flags: []string{"UP"}}, {Index: 12, Name: "wan1", Flags: []string{"UP"}}},
		Addresses: []resources.Address{{IfIndex: 11, Prefix: "192.0.2.2/24"}, {IfIndex: 12, Prefix: "198.51.100.2/30"}},
		Routes:    []resources.Route{{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24", IfIndex: 11, Gateway: "192.0.2.1"}, Protocol: 186}},
	}}
	observer, err := wan.NewObserver(wan.ObserverOptions{Kernel: kernel, Clock: &r.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)
	r.deps.WAN, r.coordinator.deps.WAN = observer, observer
	n.WAN.Mode = "FRR_ECMP"
	if e := r.coordinator.Prepare(ctx, r.target, 7); e == nil {
		t.Fatal("ECMP accepted without a sysctl lease")
	}
	n.WAN.Mode = "FRR_FAILOVER"
	n.Routing.BGP.MaxPaths = 2
	if e := r.coordinator.Prepare(ctx, r.target, 7); e == nil {
		t.Fatal("WAN failover accepted multiple active BGP paths")
	}
	n.Routing.BGP.MaxPaths = 1
	if len(r.trace) != 0 {
		t.Fatal("unsupported config reached activation I/O", r.trace)
	}
	publishRoutingWithoutFinalizing(t, r)
	if e := r.coordinator.Finalize(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	recovered, err := NewNetworkServicesCoordinator(r.deps)
	if err != nil {
		t.Fatal(err)
	}
	if e := recovered.Recover(ctx, r.running, r.generation); e != nil {
		t.Fatal(e)
	}
	b := &routingObservedBackend{activationBackend: activationBackend{r}, result: domain.RoutingStatus{
		Generation: 7, Subsystem: domain.SubsystemStatus{Configured: true, Applied: true, Reachable: true, Operational: true, State: "HEALTHY"},
	}}
	for _, peer := range n.Routing.BGP.Neighbors {
		record := domain.NetworkStatusRecord{ID: peer.ID, Generation: 7, ObservedAt: r.clock.Now()}
		b.result.BGPNeighbors = append(b.result.BGPNeighbors, domain.BGPNeighborStatus{NetworkStatusRecord: record, InterfaceID: peer.InterfaceID, Address: peer.Address, State: "Established"})
		b.result.BFD = append(b.result.BFD, domain.BFDPeerStatus{NetworkStatusRecord: record, InterfaceID: peer.InterfaceID, Address: peer.Address, LocalAddress: peer.UpdateSource, State: "UP"})
	}
	recovered.deps.Routing = func(context.Context) (routing.RoutingBackend, error) { return b, nil }
	cache, err := status.New(&r.clock)
	if err != nil {
		t.Fatal(err)
	}
	collect := func() domain.NetworkStatusPage {
		t.Helper()
		s, e := recovered.CollectRouting(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if e = cache.Publish(s); e != nil {
			t.Fatal(e)
		}
		page, e := cache.Status(ctx, domain.NetworkStatusQuery{Subsystem: "wan"})
		if e != nil {
			t.Fatal(e)
		}
		return page
	}
	assertSelected := func(page domain.NetworkStatusPage, selected string) {
		t.Helper()
		if page.Generation != 7 || !page.Status.Operational || len(page.Items) != 2 {
			t.Fatalf("invalid WAN page: %+v", page)
		}
		for _, item := range page.Items {
			row := item.WANPath
			if !row.SelectionKnown || row.Selected != (row.ID == selected) ||
				row.Selected != slices.Contains(row.SelectedPrefixes, "203.0.113.0/24") {
				t.Fatalf("invalid selection: %+v", row)
			}
		}
	}
	before := collect()
	assertSelected(before, "primary")
	if before.Status.State != "READY" || b.calls != 5 {
		t.Fatalf("expected one shared summary and four peer views: %+v, %d reads", before.Status, b.calls)
	}
	peerView, err := cache.Status(ctx, domain.NetworkStatusQuery{Subsystem: "routing", View: "bgp-neighbors"})
	if err != nil || peerView.SnapshotID != before.SnapshotID || len(peerView.Items) != 2 || b.calls != 5 {
		t.Fatalf("routing and WAN did not share one cached snapshot: %+v, %v", peerView, err)
	}
	kernel.snapshot.Routes[0].Key.IfIndex, kernel.snapshot.Routes[0].Key.Gateway = 12, "198.51.100.1"
	b.result.BFD[0].State, b.result.BGPNeighbors[0].State = "DOWN", "Idle"
	r.clock.ticks += int64(time.Second)
	after := collect()
	assertSelected(after, "backup")
	if after.Status.State != "DEGRADED" {
		t.Fatalf("primary failure should degrade WAN while the backup works: %+v", after.Status)
	}
	b.result.Generation = 6
	stale := collect()
	if stale.Status.State != "UNKNOWN" || stale.Status.Operational || len(stale.Items) != 0 {
		t.Fatalf("old generation leaked selection: %+v", stale)
	}
}

func TestRoutingReconcileOnlyReloadsVerifiedConfigDrift(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	if e := r.coordinator.Finalize(context.Background(), r.target, 7); e != nil {
		t.Fatal(e)
	}
	b := &routingObservedBackend{activationBackend: activationBackend{r}}
	r.coordinator.deps.Routing = func(context.Context) (routing.RoutingBackend, error) { return b, nil }
	r.trace = nil
	if e := r.coordinator.ReconcileRouting(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(r.trace) != 0 {
		t.Fatal("unchanged desired config caused mutations", r.trace)
	}
	b.drift = true
	if e := r.coordinator.ReconcileRouting(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(r.trace) == 0 || r.coordinator.InFlight() {
		t.Fatal("owned drift was not reconciled", r.trace)
	}
}
