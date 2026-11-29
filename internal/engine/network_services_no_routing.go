package engine

import (
	"context"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/routing"
)

// Delivery-only transactions preserve the routing journal slot without
// discovering or managing a daemon neither generation has selected.
type inactiveRouting struct{}

func (c *NetworkServicesCoordinator) routingFor(ctx context.Context, old, target domain.Config) (routing.RoutingBackend, error) {
	if routingSelected(old) || routingSelected(target) {
		return c.deps.Routing(ctx)
	}
	return inactiveRouting{}, nil
}

func (inactiveRouting) Prepare(ctx context.Context, c domain.Config, generation ns.Generation) (ns.Prepared, error) {
	if routingSelected(c) || generation == 0 {
		return ns.Prepared{}, domain.ErrNetworkServicesUnsupported
	}
	return ns.Prepared{Subsystem: "routing", Digest: ns.ConfigDigest(c), Generation: generation}, ctx.Err()
}

func (inactiveRouting) Snapshot(ctx context.Context) (ns.Snapshot, error) {
	return ns.Snapshot{Subsystem: "routing", Digest: state.Digest(nil)}, ctx.Err()
}

func (inactiveRouting) Reserve(ctx context.Context, _ []resources.RouteClaim) error { return ctx.Err() }

func (inactiveRouting) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	return ns.ApplyReceipt{Subsystem: p.Subsystem, Digest: p.Digest, Generation: p.Generation}, ctx.Err()
}

func (inactiveRouting) Verify(ctx context.Context, _ ns.Prepared) error { return ctx.Err() }

func (inactiveRouting) Restore(ctx context.Context, s ns.Snapshot) error {
	if s.WasEnabled {
		return domain.ErrNetworkServicesUnsupported
	}
	return ctx.Err()
}

func (r inactiveRouting) Quiesce(ctx context.Context, s ns.Snapshot) error {
	return r.Restore(ctx, s)
}

func (r inactiveRouting) VerifyActive(ctx context.Context, s ns.Snapshot) error {
	return r.Restore(ctx, s)
}

func (inactiveRouting) Status(ctx context.Context, _ domain.RoutingQuery) (domain.RoutingStatus, error) {
	return domain.RoutingStatus{Subsystem: domain.SubsystemStatus{State: "DISABLED"}}, ctx.Err()
}
