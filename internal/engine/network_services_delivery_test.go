package engine

import (
	"context"
	"slices"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha"
	"github.com/kltngfw/ngfw/internal/loadbalancer"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/routing"
)

type testDeliveryBackend struct {
	r        *activationRig
	name     string
	active   ns.Snapshot
	targetOn bool
}

func (b *testDeliveryBackend) Snapshot(context.Context) (ns.Snapshot, error) {
	return b.active, nil
}

func (b *testDeliveryBackend) Prepare(_ context.Context, c domain.Config, g ns.Generation) (ns.Prepared, error) {
	b.targetOn = loadBalancerSelected(c)
	if b.name == "ha" {
		b.targetOn = haSelected(c)
	}
	return ns.Prepared{Subsystem: b.name, Digest: ns.ConfigDigest(c), Generation: g}, nil
}

func (b *testDeliveryBackend) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	err := b.r.mutation(ctx, "apply-"+b.name)
	return ns.ApplyReceipt{Subsystem: b.name, Generation: p.Generation, Digest: p.Digest}, err
}

func (b *testDeliveryBackend) Verify(ctx context.Context, p ns.Prepared) error {
	b.active = ns.Snapshot{Subsystem: b.name, Generation: p.Generation, Digest: p.Digest, WasEnabled: b.targetOn}
	return b.r.step(ctx, "verify-"+b.name)
}

func (b *testDeliveryBackend) Restore(ctx context.Context, s ns.Snapshot) error {
	b.active = s
	return b.r.mutation(ctx, "restore-"+b.name)
}

func (b *testDeliveryBackend) Quiesce(ctx context.Context, _ ns.Generation) error {
	return b.r.mutation(ctx, "withdraw-vip")
}

type testLB struct{ *testDeliveryBackend }
type testHA struct{ *testDeliveryBackend }

func (testLB) Status(context.Context) (domain.LoadBalancerStatus, error) {
	return domain.LoadBalancerStatus{}, nil
}
func (testHA) Status(context.Context) (domain.HAStatus, error) {
	return domain.HAStatus{}, nil
}

type deliveryReadiness struct{ r *activationRig }

func (d deliveryReadiness) Withdraw(ctx context.Context, _ ns.Generation) error {
	return d.r.mutation(ctx, "ha-unready")
}

func (d deliveryReadiness) Accept(ctx context.Context, _ domain.Config, _ ns.Generation) error {
	return d.r.mutation(ctx, "ha-accepted")
}

func TestDeliveryTransactionOrdersVIPAndRecoversAllParticipants(t *testing.T) {
	r := newActivationRig(t)
	n := r.target.NetworkServices
	n.Routing = nil
	r.deps.Routing = func(context.Context) (routing.RoutingBackend, error) {
		t.Fatal("delivery-only transaction attempted to initialize FRR")
		return nil, nil
	}
	n.LoadBalancer = &domain.HAProxyConfig{Enabled: true,
		Services: []domain.HAProxyService{{ID: "web", ListenAddress: "192.0.2.2", Port: 8088, Mode: "HTTP", BackendID: "origin",
			Access: domain.ServiceAccess{SourceZones: []string{"wan"}, SourceCIDRs: []string{"192.0.2.0/24"}, InspectionMode: "DELIVERY_ONLY"}}},
		Backends: []domain.HAProxyBackend{{ID: "origin", Mode: "HTTP", Health: domain.LBHealthCheck{Kind: "HTTP"},
			Servers: []domain.HAProxyServer{{ID: "server", Address: "10.10.0.10", Port: 8080}}}}}
	n.HA = &domain.VRRPConfig{Enabled: true, Groups: []domain.VRRPGroup{{ID: "gateway", InterfaceID: "wan", VRID: 11,
		LocalAddress: "192.0.2.2", Addresses: []string{"192.0.2.254/24"}, Peers: []string{"192.0.2.3"}}}}
	lb := testLB{&testDeliveryBackend{r: r, name: "load_balancer", active: ns.Snapshot{Subsystem: "load_balancer", Digest: state.Digest([]byte("lb-before"))}}}
	haBackend := testHA{&testDeliveryBackend{r: r, name: "ha", active: ns.Snapshot{Subsystem: "ha", Digest: state.Digest([]byte("ha-before"))}}}
	r.deps.LoadBalancer = func(context.Context) (loadbalancer.LoadBalancerBackend, error) { return lb, nil }
	r.deps.HA = func(context.Context) (ha.HABackend, error) { return haBackend, nil }
	r.deps.HAReadiness = deliveryReadiness{r}
	ctx := context.Background()
	newCoordinator := func() {
		t.Helper()
		var err error
		r.coordinator, err = NewNetworkServicesCoordinator(r.deps)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.coordinator.Recover(ctx, r.running, r.generation); err != nil {
			t.Fatal(err)
		}
	}
	newCoordinator()
	order := func(events ...string) {
		t.Helper()
		index := -1
		for _, e := range events {
			next := slices.Index(r.trace[index+1:], e)
			if next == -1 {
				t.Fatalf("missing or out of order %q in %v", e, r.trace)
			}
			index += next + 1
		}
	}
	r.fail = "apply-ha"
	if err := r.coordinator.Prepare(ctx, r.target, 7); err != nil {
		t.Fatal(err)
	}
	if err := r.coordinator.Apply(ctx, r.target, 7); err == nil {
		t.Fatal("injected HA failure was accepted")
	}
	order("ha-unready", "guard-closed", "withdraw-vip", "legacy-apply", "apply-load_balancer", "apply-ha", "restore-legacy", "restore-ha", "restore-load_balancer", "ha-accepted")
	if lb.active.WasEnabled || haBackend.active.WasEnabled {
		t.Fatal("failed activation left delivery enabled")
	}
	r.trace = nil
	publishRoutingWithoutFinalizing(t, r)
	// Running was published, but Finalize had not opened the guard.
	newCoordinator()
	order("ha-unready", "guard-closed", "withdraw-vip", "restore-legacy", "restore-load_balancer", "restore-ha", "ha-accepted")
	if !lb.active.WasEnabled || !haBackend.active.WasEnabled || lb.active.Generation != 7 || haBackend.active.Generation != 7 {
		t.Fatal(lb.active, haBackend.active)
	}
}
