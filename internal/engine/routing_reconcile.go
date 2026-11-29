package engine

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

// FencePublished keeps the durable ownership proof and closes only M5's local
// admission. It is used when startup cannot finish the legacy lifecycle.
func (c *NetworkServicesCoordinator) FencePublished(ctx context.Context) error {
	value, generation := c.deps.Running()
	c.mu.Lock()
	defer c.mu.Unlock()
	r, found, err := c.acceptedJournal().Load()
	if err != nil || !found || !validDeliveryRecord(r) || r.TargetGeneration != generation || configDigest(r.TargetConfig) != configDigest(value) {
		c.recoveryRequired = true
		return m5Error("FENCE", ns.ErrRecovery, err)
	}
	p := &networkActivation{record: r, applied: true}
	c.recoveryRequired = true
	if err = c.phase(p, "PUBLISHED"); err != nil {
		return err
	}
	if err = c.deps.Readiness.Publish(ctx, ns.Generation(generation), false); err != nil {
		return err
	}
	if err = c.withdrawHA(ctx, &r, generation); err != nil {
		return err
	}
	if err = c.deps.Guard.Apply(ctx, r.GuardClosed); err != nil {
		return err
	}
	if err = c.deps.Guard.Verify(ctx, r.GuardClosed); err != nil {
		return err
	}
	return c.phase(p, "RECOVERY_REQUIRED")
}

// ReconcileRouting repairs only an authenticated, accepted desired generation.
// Adjacency/peer DOWN is operational health and never triggers configuration
// reloads. Verification uses a durable snapshot, not an expiring Prepare handle.
func (c *NetworkServicesCoordinator) ReconcileRouting(ctx context.Context) error {
	value, generation := c.deps.Running()
	if !domain.UsesNetworkServices(value) {
		return nil
	}
	if err := c.lockRoutingReconcile(ctx); err != nil {
		return err
	}
	defer c.mu.Unlock()
	if c.pending != nil || c.recoveryRequired || !c.recovered {
		return nil
	}
	current, currentGeneration := c.deps.Running()
	if currentGeneration != generation || configDigest(current) != configDigest(value) {
		return nil
	}
	r, found, err := c.acceptedJournal().Load()
	if err != nil || !found || !validDeliveryRecord(r) || r.TargetGeneration != generation || configDigest(r.TargetConfig) != configDigest(value) {
		c.recoveryRequired = true
		return m5Error("RECONCILE", ns.ErrRecovery, err)
	}
	if c.deps.ReclaimArtifacts != nil {
		if err := c.deps.ReclaimArtifacts(); err != nil {
			c.routingReadError = ns.ErrRecovery
			return err
		}
	}
	backend, err := c.routingFor(ctx, r.PreviousConfig, r.TargetConfig)
	if err != nil {
		c.routingReadError = routingReadCode(err)
		return err
	}
	verifier, ok := backend.(interface {
		VerifyActive(context.Context, ns.Snapshot) error
	})
	if !ok {
		return m5Error("RECONCILE", ns.ErrUnsupported, nil)
	}
	s := ns.Snapshot{Subsystem: "routing", Digest: r.Prepared[0].Digest, Generation: r.Prepared[0].Generation, Artifacts: r.Prepared[0].Artifacts, WasEnabled: routingSelected(value)}
	err = verifier.VerifyActive(ctx, s)
	if err == nil {
		err = c.verifyAcceptedDelivery(ctx, &r)
	}
	if err == nil {
		c.routingReadError = ""
		return nil
	}
	c.routingReadError = routingReadCode(err)
	var coded interface{ ErrorCode() string }
	if !errors.As(err, &coded) || (coded.ErrorCode() != "M5_VERIFY_FAILED" && coded.ErrorCode() != "M5_CONFIG_DRIFT") {
		return err
	}
	// recoverTargetLocked writes the WAL before guard/route/daemon mutations.
	// On error retain it and fence further config changes until recovery.
	p := &networkActivation{record: r, backend: backend, applied: true}
	c.pending = p
	if err = c.recoverTargetLocked(ctx, p); err != nil {
		c.recoveryRequired = true
		_ = c.phase(p, "RECOVERY_REQUIRED")
		return m5Error("RECONCILE", ns.ErrRecovery, err)
	}
	c.pending = nil
	c.routingReadError = ""
	return nil
}

// The 5s status/M1 workers can repeatedly overlap the 15s reconcile tick.
// One failed TryLock must not postpone drift detection forever. Wait briefly,
// with cancellation, then leave a long activation to its owner.
func (c *NetworkServicesCoordinator) lockRoutingReconcile(ctx context.Context) error {
	// The collector may hold the lock for its entire 4s IO budget. Give it
	// time to finish even when the periodic workers start on the same tick.
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.mu.TryLock() {
			return nil
		}
		select {
		case <-waitCtx.Done():
			if err := ctx.Err(); err != nil {
				return err
			}
			return m5Error("RECONCILE", "M5_STATUS_BUSY", nil)
		case <-ticker.C:
		}
	}
}

func (c *NetworkServicesCoordinator) RunRoutingReconcile(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			_ = c.ReconcileRouting(checkCtx)
			cancel()
		}
	}
}
