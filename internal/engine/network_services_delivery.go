package engine

import (
	"context"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type deliveryBackend interface {
	Prepare(context.Context, domain.Config, ns.Generation) (ns.Prepared, error)
	Snapshot(context.Context) (ns.Snapshot, error)
	Apply(context.Context, ns.Prepared) (ns.ApplyReceipt, error)
	Verify(context.Context, ns.Prepared) error
	Restore(context.Context, ns.Snapshot) error
}

type deliveryParticipant struct {
	name    string
	backend deliveryBackend
}

type haReadiness interface {
	Withdraw(context.Context, ns.Generation) error
	Accept(context.Context, domain.Config, ns.Generation) error
}

func loadBalancerSelected(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.LoadBalancer != nil && c.NetworkServices.LoadBalancer.Enabled
}

func haSelected(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.HA != nil && c.NetworkServices.HA.Enabled
}

func (c *NetworkServicesCoordinator) deliveryParticipants(ctx context.Context, old, target domain.Config) ([]deliveryParticipant, error) {
	var participants []deliveryParticipant
	if loadBalancerSelected(old) || loadBalancerSelected(target) {
		if c.deps.LoadBalancer == nil {
			return nil, m5Error("DELIVERY", ns.ErrUnsupported, nil)
		}
		backend, err := c.deps.LoadBalancer(ctx)
		if err != nil {
			return nil, err
		}
		participants = append(participants, deliveryParticipant{"load_balancer", backend})
	}
	if haSelected(old) || haSelected(target) {
		if c.deps.HA == nil || c.deps.HAReadiness == nil {
			return nil, m5Error("DELIVERY", ns.ErrUnsupported, nil)
		}
		backend, err := c.deps.HA(ctx)
		if err != nil {
			return nil, err
		}
		if _, ok := backend.(interface {
			Quiesce(context.Context, ns.Generation) error
		}); !ok {
			return nil, m5Error("DELIVERY", ns.ErrUnsupported, nil)
		}
		participants = append(participants, deliveryParticipant{"ha", backend})
	}
	return participants, nil
}

func validDeliveryRecord(r state.ActivationRecord) bool {
	names := []string{"routing"}
	if loadBalancerSelected(r.PreviousConfig) || loadBalancerSelected(r.TargetConfig) {
		names = append(names, "load_balancer")
	}
	if haSelected(r.PreviousConfig) || haSelected(r.TargetConfig) {
		names = append(names, "ha")
	}
	if len(r.Prepared) != len(names) || len(r.Previous) != len(names) {
		return false
	}
	for i, name := range names {
		if r.Prepared[i].Subsystem != name || r.Previous[i].Subsystem != name {
			return false
		}
	}
	return r.PreviousPublished == nil || validDeliveryRecord(*r.PreviousPublished)
}

func (c *NetworkServicesCoordinator) prepareDelivery(ctx context.Context, p *networkActivation) error {
	r := &p.record
	var err error
	p.delivery, err = c.deliveryParticipants(ctx, r.PreviousConfig, r.TargetConfig)
	if err != nil {
		return err
	}
	for _, participant := range p.delivery {
		before, err := participant.backend.Snapshot(ctx)
		if err != nil {
			return err
		}
		after, err := participant.backend.Prepare(ctx, r.TargetConfig, ns.Generation(r.TargetGeneration))
		if err != nil {
			return err
		}
		r.Previous = append(r.Previous, before)
		r.Prepared = append(r.Prepared, after)
	}
	if !validDeliveryRecord(*r) {
		return m5Error("DELIVERY", ns.ErrConflict, nil)
	}
	return nil
}

func (c *NetworkServicesCoordinator) quiesceHA(ctx context.Context, p *networkActivation, generation uint64) error {
	for _, participant := range p.delivery {
		if participant.name == "ha" {
			return participant.backend.(interface {
				Quiesce(context.Context, ns.Generation) error
			}).Quiesce(ctx, ns.Generation(generation))
		}
	}
	return nil
}

func haFenceGeneration(r *state.ActivationRecord, previous bool) uint64 {
	if previous && r.PreviousGeneration != 0 {
		return r.PreviousGeneration
	}
	return r.TargetGeneration
}

func (c *NetworkServicesCoordinator) withdrawHA(ctx context.Context, r *state.ActivationRecord, generation uint64) error {
	if !haSelected(r.PreviousConfig) && !haSelected(r.TargetConfig) {
		return nil
	}
	return c.deps.HAReadiness.Withdraw(ctx, ns.Generation(generation))
}

func (c *NetworkServicesCoordinator) acceptHA(ctx context.Context, r *state.ActivationRecord, previous bool) error {
	if !haSelected(r.PreviousConfig) && !haSelected(r.TargetConfig) {
		return nil
	}
	if previous {
		return c.deps.HAReadiness.Accept(ctx, r.PreviousConfig, ns.Generation(r.PreviousGeneration))
	}
	return c.deps.HAReadiness.Accept(ctx, r.TargetConfig, ns.Generation(r.TargetGeneration))
}

func restoreDelivery(ctx context.Context, p *networkActivation, target bool) error {
	r := &p.record
	if target {
		for i, participant := range p.delivery {
			if err := participant.backend.Restore(ctx, deliveryTarget(r, i)); err != nil {
				return err
			}
		}
		return nil
	}
	for i := len(p.delivery) - 1; i >= 0; i-- {
		if err := p.delivery[i].backend.Restore(ctx, r.Previous[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func deliveryTarget(r *state.ActivationRecord, index int) ns.Snapshot {
	v := r.Prepared[index+1]
	on := loadBalancerSelected(r.TargetConfig)
	if v.Subsystem == "ha" {
		on = haSelected(r.TargetConfig)
	}
	return ns.Snapshot{Subsystem: v.Subsystem, Generation: v.Generation, Digest: v.Digest, Artifacts: v.Artifacts, WasEnabled: on}
}

func (c *NetworkServicesCoordinator) verifyAcceptedDelivery(ctx context.Context, r *state.ActivationRecord) error {
	participants, err := c.deliveryParticipants(ctx, r.PreviousConfig, r.TargetConfig)
	if err != nil {
		return err
	}
	for i, p := range participants {
		want := deliveryTarget(r, i)
		if want.WasEnabled {
			verifier, ok := p.backend.(interface {
				VerifyActive(context.Context, ns.Snapshot) error
			})
			if !ok {
				return m5Error("RECONCILE", ns.ErrUnsupported, nil)
			}
			if err := verifier.VerifyActive(ctx, want); err != nil {
				return err
			}
		}
	}
	return nil
}
