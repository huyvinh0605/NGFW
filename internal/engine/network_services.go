package engine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha"
	"github.com/kltngfw/ngfw/internal/loadbalancer"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/routing"
	"github.com/kltngfw/ngfw/internal/wan"
)

type NetworkServicesDeps struct {
	RebindAdmission  func(context.Context, dataplane.ActivationSnapshot) (dataplane.ActivationSnapshot, error)
	Journal          *state.Journal
	Clock            ns.Clock
	Running          func() (domain.Config, uint64)
	CurrentSnapshot  func() (dataplane.ActivationSnapshot, bool)
	PrepareSnapshot  func(context.Context, domain.Config, uint64) (dataplane.ActivationSnapshot, error)
	ApplySnapshot    func(context.Context, dataplane.ActivationSnapshot) error
	RestoreSnapshot  func(context.Context, dataplane.ActivationSnapshot) error
	VerifySnapshot   func(context.Context, dataplane.ActivationSnapshot) error
	FinalizeSnapshot func(context.Context, domain.Config, uint64) error
	// This callback preserves the existing M1-M4 path, including all its legacy
	// no-M3 fast paths. It is used when neither generation selects M5.
	LegacyApply      func(context.Context, domain.Config, uint64) error
	Routing          func(context.Context) (routing.RoutingBackend, error)
	WAN              *wan.Observer
	ECMP             *wan.SysctlLease
	LoadBalancer     func(context.Context) (loadbalancer.LoadBalancerBackend, error)
	HA               func(context.Context) (ha.HABackend, error)
	HAReadiness      haReadiness
	HAStatus         func(context.Context) (domain.HAStatus, error)
	ReclaimArtifacts func() error
	Guard            ns.GuardBackend
	Ownership        ns.OwnershipPlanner
	Readiness        ns.ReadinessSink
}
type networkActivation struct {
	restoredManifest *state.ActivationRecord
	record           state.ActivationRecord
	backend          routing.RoutingBackend
	delivery         []deliveryParticipant
	expires          int64
	deadline         int64
	applied          bool
}
type NetworkServicesCoordinator struct {
	mu               sync.Mutex
	deps             NetworkServicesDeps
	pending          *networkActivation
	recoveryRequired bool
	recovered        bool
	lastRestored     *state.ActivationRecord
	routingReadError string
	wanGeneration    uint64
}

func NewNetworkServicesCoordinator(d NetworkServicesDeps) (*NetworkServicesCoordinator, error) {
	if d.Journal == nil || !filepath.IsAbs(d.Journal.Path) || d.Clock == nil || d.Running == nil || d.CurrentSnapshot == nil || d.PrepareSnapshot == nil || d.ApplySnapshot == nil || d.RestoreSnapshot == nil || d.VerifySnapshot == nil || d.FinalizeSnapshot == nil || d.LegacyApply == nil || d.Routing == nil || d.Guard == nil || d.Ownership == nil || d.Readiness == nil {
		return nil, m5Error("CONSTRUCT", ns.ErrUnsupported, nil)
	}
	return &NetworkServicesCoordinator{deps: d}, nil
}
func m5Error(phase, code string, cause error) error {
	return &ns.AdapterError{Subsystem: "network-services", Phase: phase, Code: code, Cause: cause}
}
func configDigest(c domain.Config) string {
	raw, e := json.Marshal(c)
	if e != nil {
		return ""
	}
	return state.Digest(raw)
}
func routingSelected(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.Routing != nil && c.NetworkServices.Routing.Enabled
}
func (c *NetworkServicesCoordinator) CompiledCapabilities() domain.NetworkServicesCapabilities {
	v := domain.NetworkServicesCapabilities{Schema: domain.NetworkServicesSchema, Supported: []string{"routing"}}
	if c.deps.WAN != nil {
		v.Supported = append(v.Supported, "wan")
		if c.deps.ECMP == nil {
			v.Limits = map[string]uint64{domain.NetworkLimitWANFailoverOnly: 1}
		}
	}
	if c.deps.LoadBalancer != nil {
		v.Supported = append(v.Supported, "load-balancer")
	}
	if c.deps.HA != nil && c.deps.HAReadiness != nil {
		v.Supported = append(v.Supported, "ha")
	}
	return v
}

func (c *NetworkServicesCoordinator) SupportsConfig(value domain.Config) bool {
	return domain.NetworkServicesConfigSupported(c.CompiledCapabilities(), value.NetworkServices)
}
func cloneActivationRecord(r state.ActivationRecord) (state.ActivationRecord, error) {
	raw, e := json.Marshal(r)
	if e != nil {
		return state.ActivationRecord{}, e
	}
	var out state.ActivationRecord
	e = json.Unmarshal(raw, &out)
	return out, e
}
func (c *NetworkServicesCoordinator) acceptedJournal() *state.Journal {
	return &state.Journal{Path: filepath.Join(filepath.Dir(c.deps.Journal.Path), "accepted.json")}
}

func (c *NetworkServicesCoordinator) Prepare(ctx context.Context, target domain.Config, generation uint64) error {
	// Manager snapshot is taken before the coordinator mutex: commit may call
	// Prepare before taking its activation gate, rollback after taking it.
	old, oldGeneration := c.deps.Running()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.prepareLocked(ctx, old, oldGeneration, target, generation, nil)
}

// PrepareRestoration is only for a failure after the Manager published Running.
// The desired configuration must be the exact previous known-good config. The
// old WAL is retained inside the new WAL until the newer generation finalizes.
func (c *NetworkServicesCoordinator) PrepareRestoration(ctx context.Context, target domain.Config, generation uint64) error {
	old, oldGeneration := c.deps.Running()
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pending
	if p == nil {
		return c.prepareLocked(ctx, old, oldGeneration, target, generation, nil)
	}
	if !p.applied || p.record.PreviousPublished != nil || oldGeneration == ^uint64(0) || generation != oldGeneration+1 ||
		oldGeneration != p.record.TargetGeneration || configDigest(old) != configDigest(p.record.TargetConfig) ||
		configDigest(target) != configDigest(p.record.PreviousConfig) {
		return m5Error("RESTORE_PREPARE", ns.ErrRecovery, nil)
	}
	parent, e := cloneActivationRecord(p.record)
	if e != nil {
		return e
	}
	return c.prepareLocked(ctx, old, oldGeneration, target, generation, &parent)
}

func (c *NetworkServicesCoordinator) prepareLocked(ctx context.Context, old domain.Config, oldGeneration uint64, target domain.Config, generation uint64, parent *state.ActivationRecord) error {
	if c.recoveryRequired || !c.recovered {
		return m5Error("PREPARE", ns.ErrRecovery, nil)
	}
	if !c.SupportsConfig(old) || !c.SupportsConfig(target) {
		return m5Error("PREPARE", ns.ErrUnsupported, nil)
	}
	if !domain.UsesNetworkServices(old) && !domain.UsesNetworkServices(target) && c.pending == nil {
		return nil
	}
	started := c.deps.Clock.BoottimeNS()
	if started < 0 {
		return m5Error("PREPARE", ns.ErrUnavailable, nil)
	}
	if generation <= oldGeneration || generation == 0 {
		return m5Error("PREPARE", ns.ErrConflict, nil)
	}
	if issues := (config.Validator{}).Validate(target); len(issues) > 0 {
		return m5Error("PREPARE", ns.ErrValidation, nil)
	}
	if wan.ECMPSelected(old) || wan.ECMPSelected(target) {
		if e := c.deps.ECMP.VerifyConfig(ctx, old, ns.Generation(oldGeneration)); e != nil {
			return m5Error("PREPARE", ns.ErrRecovery, e)
		}
	}
	if c.pending != nil && parent == nil {
		p := c.pending
		if !p.applied && p.record.Phase == "PREPARED" && started >= p.deadline {
			if e := c.deps.Journal.Clear(); e != nil {
				return e
			}
			c.pending = nil
		} else {
			if p.record.TargetGeneration == generation && configDigest(p.record.TargetConfig) == configDigest(target) {
				return nil
			}
			return m5Error("PREPARE", ns.ErrConflict, nil)
		}
	}
	if c.deps.ReclaimArtifacts != nil {
		if e := c.deps.ReclaimArtifacts(); e != nil {
			return m5Error("RETENTION", ns.ErrRecovery, e)
		}
	}
	previous, ok := c.deps.CurrentSnapshot()
	if !ok || previous.Generation != oldGeneration || configDigest(previous.Config) != configDigest(old) {
		return m5Error("PREPARE", ns.ErrRecovery, nil)
	}
	if e := c.deps.VerifySnapshot(ctx, previous); e != nil {
		return m5Error("PREPARE", ns.ErrConflict, e)
	}
	next, e := c.deps.PrepareSnapshot(ctx, target, generation)
	if e != nil {
		return e
	}
	if next.Generation != generation || configDigest(next.Config) != configDigest(target) {
		return m5Error("PREPARE", ns.ErrConflict, nil)
	}
	var plan ns.OwnershipPlan
	if parent != nil {
		// This proof comes from the still-durable published WAL, never from an
		// admin-supplied "verified" flag or a synthetic accepted manifest.
		planner, ok := c.deps.Ownership.(interface {
			PlanPublishedRestore(context.Context, domain.Config, domain.Config, ns.Generation) (ns.OwnershipPlan, error)
		})
		if !ok {
			return m5Error("RESTORE_PREPARE", ns.ErrUnsupported, nil)
		}
		plan, e = planner.PlanPublishedRestore(ctx, old, target, ns.Generation(generation))
	} else {
		plan, e = c.deps.Ownership.Plan(ctx, old, target, ns.Generation(generation))
	}
	if e != nil {
		return e
	}
	guardBefore, e := c.deps.Guard.Snapshot(ctx)
	if e != nil {
		return e
	}
	closed, e := c.deps.Guard.Prepare(ctx, old, target, ns.Generation(generation), false)
	if e != nil {
		return e
	}
	open, e := c.deps.Guard.Prepare(ctx, old, target, ns.Generation(generation), true)
	if e != nil {
		return e
	}
	backend, e := c.routingFor(ctx, old, target)
	if e != nil {
		return e
	}
	if _, ok := backend.(routing.Quiescer); !ok {
		return m5Error("PREPARE", ns.ErrUnsupported, nil)
	}
	before, e := backend.Snapshot(ctx)
	if e != nil {
		return e
	}
	after, e := backend.Prepare(ctx, target, ns.Generation(generation))
	if e != nil {
		return e
	}
	r := state.ActivationRecord{Schema: 1, Phase: "PREPARED", PreviousGeneration: oldGeneration, TargetGeneration: generation, PreviousConfig: old, TargetConfig: target, PreviousDataplane: previous, TargetDataplane: next, Previous: []ns.Snapshot{before}, Prepared: []ns.Prepared{after}, Ownership: plan, GuardPrevious: guardBefore, GuardClosed: closed, GuardTarget: open, WrittenAt: c.deps.Clock.Now()}
	r.PreviousPublished = parent
	p := &networkActivation{record: r, backend: backend}
	if e = c.prepareDelivery(ctx, p); e != nil {
		return e
	}
	// Detach all caller-owned slices before publishing the journal or retaining
	// a plan. The old exact mark epoch/hash is serialized, never recompiled.
	r, e = cloneActivationRecord(p.record)
	if e != nil {
		return e
	}
	now := c.deps.Clock.BoottimeNS()
	if now < 0 {
		return m5Error("PREPARE", ns.ErrUnavailable, nil)
	}
	if e = c.deps.Journal.Save(r); e != nil {
		return m5Error("PREPARE", ns.ErrRecovery, e)
	}
	p.record, p.expires, p.deadline = r, started+int64(5*time.Minute), started+int64(120*time.Second)
	c.pending = p
	return nil
}
func (c *NetworkServicesCoordinator) phase(p *networkActivation, phase string) error {
	p.record.Phase = phase
	return c.deps.Journal.Save(p.record)
}
func (c *NetworkServicesCoordinator) Apply(ctx context.Context, target domain.Config, generation uint64) error {
	old, oldGeneration := c.deps.Running()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recoveryRequired || !c.recovered {
		return m5Error("APPLY", ns.ErrRecovery, nil)
	}
	if !c.SupportsConfig(old) || !c.SupportsConfig(target) {
		return m5Error("APPLY", ns.ErrUnsupported, nil)
	}
	if c.pending == nil {
		if r := c.lastRestored; r != nil && generation == r.PreviousGeneration && configDigest(target) == configDigest(r.PreviousConfig) {
			return c.deps.VerifySnapshot(ctx, r.PreviousDataplane)
		}
		if !domain.UsesNetworkServices(old) && !domain.UsesNetworkServices(target) {
			return c.deps.LegacyApply(ctx, target, generation)
		}
		return m5Error("APPLY", ns.ErrConflict, nil)
	}
	p := c.pending
	if generation == p.record.PreviousGeneration && configDigest(target) == configDigest(p.record.PreviousConfig) && generation == oldGeneration && configDigest(old) == configDigest(target) {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if e := c.compensateLocked(restoreCtx, p); e != nil {
			c.recoveryRequired = true
			_ = c.phase(p, "RECOVERY_REQUIRED")
			return m5Error("COMPENSATE", ns.ErrRecovery, e)
		}
		c.lastRestored = &p.record
		c.pending = nil
		return nil
	}
	if p.record.TargetGeneration != generation || configDigest(p.record.TargetConfig) != configDigest(target) {
		return m5Error("APPLY", ns.ErrConflict, nil)
	}
	if p.applied {
		if (oldGeneration == p.record.PreviousGeneration && configDigest(old) == configDigest(p.record.PreviousConfig)) || (oldGeneration == generation && configDigest(old) == configDigest(target)) {
			return nil
		}
		return m5Error("APPLY", ns.ErrConflict, nil)
	}
	if oldGeneration != p.record.PreviousGeneration || configDigest(old) != configDigest(p.record.PreviousConfig) {
		return m5Error("APPLY", ns.ErrConflict, nil)
	}
	now := c.deps.Clock.BoottimeNS()
	if now < 0 || now >= p.expires {
		return m5Error("APPLY", ns.ErrConflict, nil)
	}
	remaining := time.Duration(p.deadline - now)
	if remaining <= 0 {
		return m5Error("APPLY", "M5_TIMEOUT", nil)
	}
	applyCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	if e := c.applyLocked(applyCtx, p); e != nil {
		restoreCtx, stop := context.WithTimeout(context.Background(), 60*time.Second)
		defer stop()
		if restoreErr := c.compensateLocked(restoreCtx, p); restoreErr != nil {
			c.recoveryRequired = true
			_ = c.phase(p, "RECOVERY_REQUIRED")
			return m5Error("APPLY", ns.ErrRecovery, errors.Join(e, restoreErr))
		}
		c.pending = nil
		c.lastRestored = &p.record
		return m5Error("APPLY", "M5_APPLY_FAILED", e)
	}
	p.applied = true
	return nil
}
func (c *NetworkServicesCoordinator) applyLocked(ctx context.Context, p *networkActivation) error {
	r := &p.record
	if e := c.phase(p, "APPLYING"); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.TargetGeneration), false); e != nil {
		return e
	}
	if e := c.withdrawHA(ctx, r, r.TargetGeneration); e != nil {
		return e
	}
	if e := c.deps.Guard.Apply(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.deps.Guard.Verify(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.quiesceHA(ctx, p, r.TargetGeneration); e != nil {
		return e
	}
	retainECMP := wan.SameLeaseScope(r.PreviousConfig, r.TargetConfig)
	if r.Ownership.QuiesceRouting || (usesECMPLease(r) && !retainECMP) {
		if e := p.backend.(routing.Quiescer).Quiesce(ctx, r.Previous[0]); e != nil {
			return e
		}
	}
	if usesECMPLease(r) {
		if e := c.deps.ECMP.VerifyConfig(ctx, r.PreviousConfig, ns.Generation(r.PreviousGeneration)); e != nil {
			return e
		}
		if !retainECMP {
			if e := c.releaseECMP(ctx, r); e != nil {
				return e
			}
		}
	}
	if e := c.phase(p, "QUIESCED"); e != nil {
		return e
	}
	if e := p.backend.Reserve(ctx, r.Ownership.Reserved); e != nil {
		return e
	}
	if e := c.phase(p, "RESERVED"); e != nil {
		return e
	}
	if e := c.deps.Ownership.Enter(ctx, r.Ownership, false); e != nil {
		return e
	}
	if e := c.deps.ApplySnapshot(ctx, r.TargetDataplane); e != nil {
		return e
	}
	if e := c.phase(p, "LEGACY_APPLIED"); e != nil {
		return e
	}
	if e := c.deps.Ownership.Verify(ctx, r.Ownership.Target); e != nil {
		return e
	}
	if retainECMP {
		if e := c.deps.ECMP.RenewGeneration(ctx, r.PreviousConfig, r.TargetConfig, ns.Generation(r.PreviousGeneration), ns.Generation(r.TargetGeneration)); e != nil {
			return e
		}
	} else if e := c.applyECMP(ctx, r.TargetConfig, r.TargetGeneration); e != nil {
		return e
	}
	receipt, e := p.backend.Apply(ctx, r.Prepared[0])
	if e != nil {
		return e
	}
	r.Receipts = []ns.ApplyReceipt{receipt}
	if e = p.backend.Verify(ctx, r.Prepared[0]); e != nil {
		return e
	}
	for i, participant := range p.delivery {
		receipt, err := participant.backend.Apply(ctx, r.Prepared[i+1])
		if err != nil {
			return err
		}
		r.Receipts = append(r.Receipts, receipt)
		if err := participant.backend.Verify(ctx, r.Prepared[i+1]); err != nil {
			return err
		}
	}
	if e = c.phase(p, "EXTERNAL_APPLIED"); e != nil {
		return e
	}
	if e = c.deps.VerifySnapshot(ctx, r.TargetDataplane); e != nil {
		return e
	}
	return c.phase(p, "APPLIED") // admission stays closed until Running publication
}
func (c *NetworkServicesCoordinator) compensateLocked(ctx context.Context, p *networkActivation) error {
	r := &p.record
	if e := c.phase(p, "COMPENSATING"); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.PreviousGeneration), false); e != nil {
		return e
	}
	if e := c.withdrawHA(ctx, r, haFenceGeneration(r, true)); e != nil {
		return e
	}
	if e := c.deps.Guard.Apply(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.deps.Guard.Verify(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.quiesceHA(ctx, p, haFenceGeneration(r, true)); e != nil {
		return e
	}
	quiescer, ok := p.backend.(routing.Quiescer)
	if !ok {
		return m5Error("COMPENSATE", ns.ErrUnsupported, nil)
	}
	if e := quiescer.Quiesce(ctx, r.Previous[0]); e != nil {
		return e
	}
	if e := c.releaseECMP(ctx, r); e != nil {
		return e
	}
	if e := p.backend.Reserve(ctx, r.Ownership.Reserved); e != nil {
		return e
	}
	if e := c.deps.Ownership.Enter(ctx, r.Ownership, true); e != nil {
		return e
	}
	if e := c.deps.RestoreSnapshot(ctx, r.PreviousDataplane); e != nil {
		return e
	}
	if e := c.applyECMP(ctx, r.PreviousConfig, r.PreviousGeneration); e != nil {
		return e
	}
	if e := p.backend.Restore(ctx, r.Previous[0]); e != nil {
		return e
	}
	if e := restoreDelivery(ctx, p, false); e != nil {
		return e
	}
	if e := c.deps.Ownership.Verify(ctx, r.Ownership.Previous); e != nil {
		return e
	}
	if e := c.deps.VerifySnapshot(ctx, r.PreviousDataplane); e != nil {
		return e
	}
	if e := c.deps.Guard.Restore(ctx, r.GuardPrevious); e != nil {
		return e
	}
	if e := c.deps.FinalizeSnapshot(ctx, r.PreviousConfig, r.PreviousGeneration); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.PreviousGeneration), routingSelected(r.PreviousConfig)); e != nil {
		return e
	}
	if e := c.deps.Ownership.Complete(ctx, r.Ownership, true); e != nil {
		return e
	}
	if parent := r.PreviousPublished; parent != nil {
		// Never clear the only durable proof of the previously published
		// generation. Finish that transaction if this restoration aborts.
		copy, e := cloneActivationRecord(*parent)
		if e != nil {
			return e
		}
		return c.recoverTargetLocked(ctx, &networkActivation{record: copy, backend: p.backend, applied: true})
	}
	if e := c.acceptHA(ctx, r, true); e != nil {
		return e
	}
	if p.restoredManifest != nil {
		if err := c.acceptedJournal().Save(*p.restoredManifest); err != nil {
			return err
		}
	}
	return c.deps.Journal.Clear()
}
func (c *NetworkServicesCoordinator) Finalize(ctx context.Context, target domain.Config, generation uint64) error {
	running, runningGeneration := c.deps.Running()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recoveryRequired || !c.recovered {
		return m5Error("FINALIZE", ns.ErrRecovery, nil)
	}
	if c.pending == nil {
		if r := c.lastRestored; r != nil && generation == r.PreviousGeneration && configDigest(target) == configDigest(r.PreviousConfig) {
			return c.deps.FinalizeSnapshot(ctx, target, generation)
		}
		if !domain.UsesNetworkServices(target) {
			return c.deps.FinalizeSnapshot(ctx, target, generation)
		}
		accepted, ok, e := c.acceptedJournal().Load()
		if e != nil || !ok || accepted.TargetGeneration != generation || configDigest(accepted.TargetConfig) != configDigest(target) {
			return m5Error("FINALIZE", ns.ErrConflict, e)
		}
		return nil
	}
	p := c.pending
	if !p.applied && p.record.Phase == "PREPARED" && runningGeneration == p.record.PreviousGeneration &&
		generation == runningGeneration && configDigest(running) == configDigest(p.record.PreviousConfig) && configDigest(target) == configDigest(running) {
		if p.record.PreviousPublished != nil {
			return m5Error("FINALIZE", ns.ErrRecovery, nil)
		}
		// A conflict/cancellation before Apply must retire the prepared-only
		// WAL without touching any FRR, route or admission state.
		if e := c.deps.Journal.Clear(); e != nil {
			return e
		}
		c.pending = nil
		return c.deps.FinalizeSnapshot(ctx, target, generation)
	}
	if !p.applied || p.record.TargetGeneration != generation || runningGeneration != generation || configDigest(target) != configDigest(p.record.TargetConfig) || configDigest(running) != configDigest(target) {
		return m5Error("FINALIZE", ns.ErrConflict, nil)
	}
	if e := c.phase(p, "PUBLISHED"); e != nil {
		return e
	}
	if e := c.finalizeLocked(ctx, p); e != nil {
		fence, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = c.withdrawHA(fence, &p.record, generation)
		_ = c.deps.Readiness.Publish(fence, ns.Generation(generation), false)
		_ = c.deps.Guard.Apply(fence, p.record.GuardClosed)
		return m5Error("FINALIZE", ns.ErrRecovery, e)
	}
	c.pending = nil
	return nil
}
func (c *NetworkServicesCoordinator) finalizeLocked(ctx context.Context, p *networkActivation) error {
	r := &p.record
	if e := c.deps.VerifySnapshot(ctx, r.TargetDataplane); e != nil {
		return e
	}
	if e := c.deps.Ownership.Verify(ctx, r.Ownership.Target); e != nil {
		return e
	}
	if e := p.backend.Verify(ctx, r.Prepared[0]); e != nil {
		return e
	}
	for i, participant := range p.delivery {
		if err := participant.backend.Verify(ctx, r.Prepared[i+1]); err != nil {
			return err
		}
	}
	if usesECMPLease(r) {
		if e := c.deps.ECMP.VerifyConfig(ctx, r.TargetConfig, ns.Generation(r.TargetGeneration)); e != nil {
			return e
		}
	}
	if e := c.deps.Guard.Apply(ctx, r.GuardTarget); e != nil {
		return e
	}
	if e := c.deps.Guard.Verify(ctx, r.GuardTarget); e != nil {
		return e
	}
	if e := c.deps.FinalizeSnapshot(ctx, r.TargetConfig, r.TargetGeneration); e != nil {
		return e
	}
	accepted := *r
	accepted.Phase = "FINALIZED"
	accepted.PreviousPublished = nil
	if e := c.acceptedJournal().Save(accepted); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.TargetGeneration), routingSelected(r.TargetConfig)); e != nil {
		return e
	}
	if e := c.deps.Ownership.Complete(ctx, r.Ownership, false); e != nil {
		return e
	}
	if e := c.acceptHA(ctx, r, false); e != nil {
		return e
	}
	return c.deps.Journal.Clear()
}

// Recover is an explicit startup action before workers/IPC accept mutations.
// Running's exact generation+digest decides publication; a WAL phase alone does
// not. A missing WAL/manifest on a never-M5 appliance invokes no tools/writes.
func (c *NetworkServicesCoordinator) Recover(ctx context.Context, running domain.Config, generation uint64) error {
	return c.RecoverWithWeb(ctx, running, generation, nil)
}

// Rebind only the process identity in the selected WAL side, while the
// existing HA/route guard is closed. All routing proofs and checks still run.
func (c *NetworkServicesCoordinator) RecoverWithWeb(ctx context.Context, running domain.Config, generation uint64, rebind func(context.Context, dataplane.ActivationSnapshot) (dataplane.ActivationSnapshot, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.SupportsConfig(running) {
		c.recoveryRequired = true
		return m5Error("RECOVER", ns.ErrUnsupported, nil)
	}
	r, exists, e := c.deps.Journal.Load()
	walExisted := exists
	if e != nil {
		c.recoveryRequired = true
		return m5Error("RECOVER", ns.ErrRecovery, e)
	}
	if !exists {
		r, exists, e = c.acceptedJournal().Load()
		if e != nil {
			c.recoveryRequired = true
			return m5Error("RECOVER", ns.ErrRecovery, e)
		}
		if !exists {
			if domain.UsesNetworkServices(running) {
				c.recoveryRequired = true
				return m5Error("RECOVER", ns.ErrRecovery, nil)
			}
			if e = c.checkInactiveECMP(ctx, running, generation); e != nil {
				c.recoveryRequired = true
				return m5Error("RECOVER", ns.ErrRecovery, e)
			}
			c.recovered = true
			return nil
		}
	}
	oldMatch := generation == r.PreviousGeneration && configDigest(running) == configDigest(r.PreviousConfig)
	targetMatch := generation == r.TargetGeneration && configDigest(running) == configDigest(r.TargetConfig)
	valid := validDeliveryRecord(r)
	// A finalized disable with no WAL has released its resources. Later
	// ordinary commits (including the old-compatible commits for downgrade)
	// use the legacy path and do not update that accepted manifest. Recover
	// their current Running without replaying the older disabled snapshot.
	if !walExisted && valid && r.Phase == "FINALIZED" && r.PreviousPublished == nil &&
		!domain.UsesNetworkServices(r.TargetConfig) && !domain.UsesNetworkServices(running) &&
		(targetMatch || generation > r.TargetGeneration) {
		if e = c.checkInactiveECMP(ctx, running, generation); e != nil {
			c.recoveryRequired = true
			return m5Error("RECOVER", ns.ErrRecovery, e)
		}
		c.recovered = true
		c.recoveryRequired = false
		return nil
	}
	if (!oldMatch && !targetMatch) || !valid ||
		!c.SupportsConfig(r.PreviousConfig) || !c.SupportsConfig(r.TargetConfig) {
		c.recoveryRequired = true
		return m5Error("RECOVER", ns.ErrRecovery, nil)
	}
	if oldMatch && r.Phase == "PREPARED" && r.PreviousPublished == nil && !domain.UsesNetworkServices(running) {
		// A never-enabled/disabled M5 target can leave preparation without
		// starting any provider; the normal legacy startup still restores its
		// dataplane. An already-enabled Running must take compensation below:
		// a fresh process has not verified its nft/M4 state, and a reboot may
		// have lost kernel objects even though this transaction never applied.
		if e = c.deps.Journal.Clear(); e != nil {
			c.recoveryRequired = true
			return e
		}
		c.pending = nil
		c.recoveryRequired = false
		c.recovered = true
		return nil
	}
	// A valid owned WAL/accepted snapshot is enough to fence new M5 admission
	// before package/daemon discovery. A missing or drifted FRR profile must not
	// leave an already-published service's admission open during failed startup.
	fence := &networkActivation{record: r}
	if e = c.deps.Journal.Save(r); e != nil {
		c.recoveryRequired = true
		return m5Error("RECOVER", ns.ErrRecovery, e)
	}
	if e = c.deps.Readiness.Publish(ctx, ns.Generation(generation), false); e == nil {
		e = c.withdrawHA(ctx, &r, haFenceGeneration(&r, oldMatch))
	}
	if e == nil {
		e = c.deps.Guard.Apply(ctx, r.GuardClosed)
	}
	if e == nil {
		e = c.deps.Guard.Verify(ctx, r.GuardClosed)
	}
	if e != nil {
		c.recoveryRequired = true
		_ = c.phase(fence, "RECOVERY_REQUIRED")
		return m5Error("RECOVER", ns.ErrRecovery, e)
	}
	if targetMatch && r.Phase == "FINALIZED" && wan.ECMPSelected(running) {
		if e = c.deps.ECMP.RequireOwnedLease(running, ns.Generation(generation)); e != nil {
			// Keep FINALIZED so a subsequent boot still requires the proof.
			c.recoveryRequired = true
			return m5Error("RECOVER", ns.ErrRecovery, e)
		}
	}
	if c.deps.RebindAdmission != nil {
		selected := &r.TargetDataplane
		if oldMatch {
			selected = &r.PreviousDataplane
		}
		fresh, err := c.deps.RebindAdmission(ctx, *selected)
		if err != nil {
			c.recoveryRequired = true
			return m5Error("RECOVER", ns.ErrRecovery, err)
		}
		*selected = fresh
		if oldMatch && r.PreviousPublished != nil {
			r.PreviousPublished.TargetDataplane = fresh
		}
		if err = c.deps.Journal.Save(r); err != nil {
			c.recoveryRequired = true
			return err
		}
	}
	var restoredManifest *state.ActivationRecord
	if rebind != nil && domain.RequiresWebRuntime(running) {
		selected := &r.TargetDataplane
		if oldMatch {
			selected = &r.PreviousDataplane
		}
		// Preserve the previously finalized routing manifest on a pre-publication
		// rollback. The WAL may already carry a newer process pin after a crash.
		if oldMatch && r.PreviousPublished == nil && domain.UsesNetworkServices(running) {
			accepted, found, err := c.acceptedJournal().Load()
			if err != nil || !found || accepted.Phase != "FINALIZED" || accepted.TargetGeneration != generation ||
				configDigest(accepted.TargetConfig) != configDigest(running) || !sameWebPlan(accepted.TargetDataplane, *selected) {
				c.recoveryRequired = true
				return m5Error("RECOVER", ns.ErrRecovery, err)
			}
			restoredManifest = &accepted
		}
		fresh, err := rebind(ctx, *selected)
		if err != nil {
			c.recoveryRequired = true
			return m5Error("RECOVER", ns.ErrRecovery, err)
		}
		*selected = fresh
		if restoredManifest != nil {
			restoredManifest.TargetDataplane = fresh
		}
		if oldMatch && r.PreviousPublished != nil {
			r.PreviousPublished.TargetDataplane = fresh
		}
		if err = c.deps.Journal.Save(r); err != nil {
			c.recoveryRequired = true
			return err
		}
	}
	fence.record = r
	backend, e := c.routingFor(ctx, r.PreviousConfig, r.TargetConfig)
	if e != nil {
		c.recoveryRequired = true
		_ = c.phase(fence, "RECOVERY_REQUIRED")
		return e
	}
	participants, e := c.deliveryParticipants(ctx, r.PreviousConfig, r.TargetConfig)
	if e != nil {
		c.recoveryRequired = true
		_ = c.phase(fence, "RECOVERY_REQUIRED")
		return e
	}
	p := &networkActivation{record: r, backend: backend, delivery: participants, applied: targetMatch, restoredManifest: restoredManifest}
	c.pending = p
	if oldMatch && r.Phase == "PREPARED" && r.PreviousPublished != nil {
		parent, cloneErr := cloneActivationRecord(*r.PreviousPublished)
		if cloneErr != nil {
			return cloneErr
		}
		e = c.recoverTargetLocked(ctx, &networkActivation{record: parent, backend: backend, applied: true})
	} else if oldMatch {
		e = c.compensateLocked(ctx, p)
	} else {
		e = c.recoverTargetLocked(ctx, p)
	}
	if e != nil {
		c.recoveryRequired = true
		_ = c.phase(p, "RECOVERY_REQUIRED")
		return m5Error("RECOVER", ns.ErrRecovery, e)
	}
	c.pending = nil
	c.recoveryRequired = false
	c.recovered = true
	return nil
}
func (c *NetworkServicesCoordinator) recoverTargetLocked(ctx context.Context, p *networkActivation) error {
	r := &p.record
	var err error
	p.backend, err = c.routingFor(ctx, r.PreviousConfig, r.TargetConfig)
	if err != nil {
		return err
	}
	p.delivery, err = c.deliveryParticipants(ctx, r.PreviousConfig, r.TargetConfig)
	if err != nil {
		return err
	}
	// Recreate the WAL before touching an accepted configuration after reboot.
	if e := c.phase(p, "PUBLISHED"); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.TargetGeneration), false); e != nil {
		return e
	}
	if e := c.withdrawHA(ctx, r, r.TargetGeneration); e != nil {
		return e
	}
	if e := c.deps.Guard.Apply(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.deps.Guard.Verify(ctx, r.GuardClosed); e != nil {
		return e
	}
	if e := c.quiesceHA(ctx, p, r.TargetGeneration); e != nil {
		return e
	}
	q, ok := p.backend.(routing.Quiescer)
	if !ok {
		return m5Error("RECOVER", ns.ErrUnsupported, nil)
	}
	if e := q.Quiesce(ctx, r.Previous[0]); e != nil {
		return e
	}
	if e := c.releaseECMP(ctx, r); e != nil {
		return e
	}
	if e := p.backend.Reserve(ctx, r.Ownership.Reserved); e != nil {
		return e
	}
	if e := c.deps.Ownership.Enter(ctx, r.Ownership, false); e != nil {
		return e
	}
	if e := c.deps.RestoreSnapshot(ctx, r.TargetDataplane); e != nil {
		return e
	}
	if e := c.applyECMP(ctx, r.TargetConfig, r.TargetGeneration); e != nil {
		return e
	}
	a := r.Prepared[0]
	s := ns.Snapshot{Subsystem: a.Subsystem, Digest: a.Digest, Generation: a.Generation, Artifacts: a.Artifacts, WasEnabled: routingSelected(r.TargetConfig)}
	if e := p.backend.Restore(ctx, s); e != nil {
		return e
	}
	if e := restoreDelivery(ctx, p, true); e != nil {
		return e
	}
	if e := c.deps.Ownership.Verify(ctx, r.Ownership.Target); e != nil {
		return e
	}
	if e := c.deps.VerifySnapshot(ctx, r.TargetDataplane); e != nil {
		return e
	}
	if e := c.deps.Guard.Apply(ctx, r.GuardTarget); e != nil {
		return e
	}
	if e := c.deps.Guard.Verify(ctx, r.GuardTarget); e != nil {
		return e
	}
	if e := c.deps.FinalizeSnapshot(ctx, r.TargetConfig, r.TargetGeneration); e != nil {
		return e
	}
	accepted := *r
	accepted.Phase = "FINALIZED"
	accepted.PreviousPublished = nil
	if e := c.acceptedJournal().Save(accepted); e != nil {
		return e
	}
	if e := c.deps.Readiness.Publish(ctx, ns.Generation(r.TargetGeneration), routingSelected(r.TargetConfig)); e != nil {
		return e
	}
	if e := c.deps.Ownership.Complete(ctx, r.Ownership, false); e != nil {
		return e
	}
	if e := c.acceptHA(ctx, r, false); e != nil {
		return e
	}
	return c.deps.Journal.Clear()
}

// InFlight is process-local state for future reconcile/status workers. It does
// not cause a daemon probe or create a global RuntimeEvent.
func (c *NetworkServicesCoordinator) InFlight() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending != nil || c.recoveryRequired
}

// Verify both hashes first, then compare every compiler input except the
// process receipt and its derived hash. The active WAL pin is authenticated
// separately by the Web owner before a new one can be issued.
func sameWebPlan(a, b dataplane.ActivationSnapshot) bool {
	if a.WebArtifacts == nil || b.WebArtifacts == nil {
		return false
	}
	if _, err := dataplane.CompileActivationSnapshot(a); err != nil {
		return false
	}
	if _, err := dataplane.CompileActivationSnapshot(b); err != nil {
		return false
	}
	a.WebArtifacts, b.WebArtifacts = nil, nil
	a.ArtifactHash, b.ArtifactHash = "", ""
	return reflect.DeepEqual(a, b)
}
