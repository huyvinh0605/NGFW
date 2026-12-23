package networkservices

import (
	"context"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

// Admission and readiness are transaction dependencies, separate from the
// routing daemon. A successful reload alone cannot open a new control plane.
type GuardBackend interface {
	Snapshot(context.Context) (Snapshot, error)
	Prepare(context.Context, domain.Config, domain.Config, Generation, bool) (Prepared, error)
	Apply(context.Context, Prepared) error
	Verify(context.Context, Prepared) error
	Restore(context.Context, Snapshot) error
}
type ReadinessSink interface {
	Publish(context.Context, Generation, bool) error
}

type OwnershipPlan struct {
	Schema             uint16                 `json:"schema"`
	PreviousGeneration uint64                 `json:"previous_generation"`
	TargetGeneration   uint64                 `json:"target_generation"`
	PreviousDigest     string                 `json:"previous_digest"`
	TargetDigest       string                 `json:"target_digest"`
	PreviousManaged    bool                   `json:"previous_managed"`
	TargetManaged      bool                   `json:"target_managed"`
	Previous           []resources.RouteClaim `json:"previous"`
	Target             []resources.RouteClaim `json:"target"`
	Reserved           []resources.RouteClaim `json:"reserved"`
	QuiesceRouting     bool                   `json:"quiesce_routing"`
}

// Plan is read-only and proves foreign-route absence. Enter selects the
// journaled proof used by M1's ownership hook; it never writes a kernel object.
// Verify performs exact kernel readback after M1. No route adoption by prefix.
type OwnershipPlanner interface {
	Plan(context.Context, domain.Config, domain.Config, Generation) (OwnershipPlan, error)
	Enter(context.Context, OwnershipPlan, bool) error
	Verify(context.Context, []resources.RouteClaim) error
	Complete(context.Context, OwnershipPlan, bool) error
}
