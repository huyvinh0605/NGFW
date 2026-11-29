package routing

import (
	"context"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

type RoutingBackend interface {
	Prepare(context.Context, domain.Config, ns.Generation) (ns.Prepared, error)
	Snapshot(context.Context) (ns.Snapshot, error)
	Reserve(context.Context, []resources.RouteClaim) error
	Apply(context.Context, ns.Prepared) (ns.ApplyReceipt, error)
	Verify(context.Context, ns.Prepared) error
	Restore(context.Context, ns.Snapshot) error
	Status(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error)
}

// Quiescer stops the owned routing instance before an affected M1 link change
// or compensation. The exact journaled snapshot is the ownership proof, even
// when a partially applied daemon config can no longer pass a live diff.
type Quiescer interface {
	Quiesce(context.Context, ns.Snapshot) error
}
