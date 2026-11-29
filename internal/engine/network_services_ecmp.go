package engine

import (
	"context"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/wan"
)

func usesECMPLease(r *state.ActivationRecord) bool {
	return wan.ECMPSelected(r.PreviousConfig) || wan.ECMPSelected(r.TargetConfig)
}

func (c *NetworkServicesCoordinator) checkInactiveECMP(ctx context.Context, value domain.Config, generation uint64) error {
	if c.deps.ECMP == nil {
		return nil
	}
	return c.deps.ECMP.VerifyConfig(ctx, value, ns.Generation(generation))
}

func (c *NetworkServicesCoordinator) releaseECMP(ctx context.Context, r *state.ActivationRecord) error {
	if !usesECMPLease(r) {
		return nil
	}
	return c.deps.ECMP.ReleaseForTransition(ctx,
		wan.IdentityFor(r.PreviousConfig, ns.Generation(r.PreviousGeneration)),
		wan.IdentityFor(r.TargetConfig, ns.Generation(r.TargetGeneration)),
	)
}

func (c *NetworkServicesCoordinator) applyECMP(ctx context.Context, value domain.Config, generation uint64) error {
	if !wan.ECMPSelected(value) {
		return nil
	}
	// M1 has installed the exact target links. The outer WAL binds the target
	// config and generation, and the lease WAL captures the live values before
	// writing. This also covers newly created VLANs and new-boot link indices.
	p, err := c.deps.ECMP.Prepare(ctx, value, ns.Generation(generation))
	if err != nil {
		return err
	}
	return c.deps.ECMP.Apply(ctx, p)
}
