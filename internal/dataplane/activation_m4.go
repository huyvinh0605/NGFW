package dataplane

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type ProxyRoutingManager interface {
	Preflight(context.Context) error
	Ensure(context.Context) error
	Remove(context.Context) error
	Verify(context.Context) error
}

func snapshotUsesM4(snapshot *ActivationSnapshot) bool {
	return snapshot != nil && snapshot.ProxyPlan != nil && snapshot.ProxyPlan.Enabled
}

func withM4Bundle(bundle RulesetBundle, value domain.Config, plan ProxySelectionPlan) (RulesetBundle, error) {
	selector, err := RenderM4TPROXYSelection(value, plan)
	if err != nil {
		return RulesetBundle{}, err
	}
	bundle.ProxySchema = ProxySchemaScript()
	bundle.PolicyTransaction += "\n" + selector + renderM4RuntimeGuards(value, plan.Enabled)
	if len(bundle.ExpectedObjects) == 0 {
		bundle.ExpectedObjects = []string{"inet/ngfw", "inet/ngfw_runtime", "inet/ngfw_inspection"}
	}
	bundle.ExpectedObjects = append(bundle.ExpectedObjects, "inet/ngfw_proxy")
	return bundle, nil
}

// The sets stay in their original tables. Only the owned chains are replaced,
// preserving live timeout elements across commits and rollback. These guards
// precede TPROXY because intercepted packets no longer visit the forward hook.
func renderM4RuntimeGuards(value domain.Config, enabled bool) string {
	var out strings.Builder
	for _, table := range []string{"ngfw_runtime", "ngfw_inspection"} {
		fmt.Fprintf(&out, "add chain inet %s m4_guard { type filter hook prerouting priority -95; policy accept; }\nflush chain inet %s m4_guard\n", table, table)
		if !enabled {
			continue
		}
		prefix := "add rule inet " + table + " m4_guard "
		out.WriteString(prefix + "fib daddr type local return\n")
		out.WriteString(prefix + "iifname \"lo\" return\n")
		for _, iface := range value.Interfaces {
			if iface.Mode == domain.InterfaceManagement {
				out.WriteString(prefix + "iifname " + quoteSet([]string{iface.SystemName}) + " return\n")
				out.WriteString(prefix + "fib daddr oifname " + quoteSet([]string{iface.SystemName}) + " return\n")
			}
		}
		if table == "ngfw_runtime" {
			for _, rule := range []string{"ct state invalid drop", "ct id @revoked_ctids drop", "ip saddr @source_blocks drop", "ip daddr @source_blocks drop"} {
				out.WriteString(prefix + rule + "\n")
			}
		} else {
			out.WriteString(prefix + "meta l4proto { tcp, udp } ct id vmap @app_denied_v4\n")
		}
	}
	return out.String()
}

// PreflightSnapshot binds M4's immutable installed artifact identity before an
// outer routing WAL is written. It performs the existing read-only routing and
// proxy handshake, without applying network/nft changes. The caller retires the
// gate preparation on abort/finalization, just as in the legacy activation.
func (c *Controller) PreflightSnapshot(ctx context.Context, target ActivationSnapshot) (ActivationSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	target = cloneActivationSnapshot(target)
	if _, err := CompileActivationSnapshot(target); err != nil {
		return ActivationSnapshot{}, err
	}
	if err := c.requireAdmissionBackend(target); err != nil {
		return ActivationSnapshot{}, err
	}
	if backend, ok := c.rules.(AdmissionActivationBackend); ok && c.hasRegisteredAdmission() {
		if err := backend.PreflightAdmission(ctx, target.AdmissionPlan); err != nil {
			return ActivationSnapshot{}, err
		}
	}
	if err := c.prepareM4(ctx, &target); err != nil {
		return ActivationSnapshot{}, err
	}
	return target, nil
}

func (c *Controller) prepareM4(ctx context.Context, target *ActivationSnapshot) error {
	if !snapshotUsesM4(target) {
		return nil
	}
	// New schema support must not activate the legacy Suricata proxy under a
	// Squid selector. Replaced by verified web preparation in WI-06.
	if domain.UsesWebInspection(target.Config) {
		return c.prepareWebSelector(ctx, target)
	}
	if target.WebArtifacts != nil || domain.EffectiveWebBackend(target.Config) != domain.WebBackendLegacy {
		return domain.ErrWebUnavailable
	}
	if c.ProxyRouting == nil || c.PrepareProxy == nil {
		return ErrM4ActivationUnavailable
	}
	// A restart recompiles with a new conntrack epoch, but must retain the
	// already accepted artifact identity for the same Running config/version.
	if target.ProxyArtifacts == nil {
		targetHash, _ := configChecksum(target.Config)
		for _, durable := range []*ActivationSnapshot{c.currentSnapshot, c.recoverySnapshot} {
			if durable == nil || durable.ProxyArtifacts == nil || durable.Generation != target.Generation {
				continue
			}
			durableHash, _ := configChecksum(durable.Config)
			if targetHash == durableHash {
				copy := *durable.ProxyArtifacts
				target.ProxyArtifacts = &copy
				break
			}
		}
	}
	if err := c.ProxyRouting.Preflight(ctx); err != nil {
		return fmt.Errorf("M4 policy routing preflight: %w", err)
	}
	artifacts, err := c.PrepareProxy(ctx, target.Config, target.Generation)
	if err != nil {
		return err
	}
	if target.ProxyArtifacts != nil && *target.ProxyArtifacts != artifacts {
		return errors.New("M4 installed artifacts differ from activation snapshot")
	}
	if artifacts.RulesetID != domain.EffectiveRequestGateConfig(target.Config).RulesetID || len(artifacts.RulesetHash) != 64 || len(artifacts.WorkerConfigHash) != 64 {
		return errors.New("M4 preflight returned incomplete artifact identity")
	}
	target.ProxyArtifacts = &artifacts
	target.ArtifactHash, err = activationArtifactHash(*target)
	return err
}

// Kernel observations are refreshed on a bounded monitor, never by forking
// ip/nft for each HTTP request. Every activation invalidates the observation
// immediately; only verification of the published snapshot can restore it.
type m4RuntimeIdentity struct {
	web        *domain.WebKernelReceipt
	observed   time.Time
	generation uint64
	artifacts  domain.RequestGateArtifacts
}

func (c *Controller) M4InterceptionReady(generation uint64) bool {
	state := c.m4Runtime.Load()
	return state != nil && generation != 0 && state.generation == generation && (state.web == nil || time.Since(state.observed) < 3*time.Second)
}

func (c *Controller) M4Artifacts(generation uint64) domain.RequestGateArtifacts {
	state := c.m4Runtime.Load()
	if state != nil && state.generation == generation {
		return state.artifacts
	}
	return domain.RequestGateArtifacts{}
}

func (c *Controller) refreshM4ReadinessLocked(parent context.Context) {
	if c.recoveryPending || !snapshotUsesM4(c.currentSnapshot) || (c.currentSnapshot.WebArtifacts == nil && (c.prepared || c.currentSnapshot.ProxyArtifacts == nil)) || c.ProxyRouting == nil {
		c.m4Runtime.Store(nil)
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if c.VerifyActivation(ctx, *c.currentSnapshot) != nil {
		c.m4Runtime.Store(nil)
		return
	}
	c.storeM4Readback(c.currentSnapshot)
}

func (c *Controller) RefreshM4Readiness(ctx context.Context) {
	if !c.mu.TryLock() {
		return
	}
	if c.recoveryPending || !snapshotUsesM4(c.currentSnapshot) || (c.currentSnapshot.WebArtifacts == nil && (c.prepared || c.currentSnapshot.ProxyArtifacts == nil)) || c.ProxyRouting == nil {
		c.m4Runtime.Store(nil)
		c.mu.Unlock()
		return
	}
	// Kernel readback can take seconds. Holding the activation mutex here
	// makes Admission's nonblocking telemetry mistake an ordinary health
	// check for an unfinished commit, and can starve its counter sampling.
	installed := c.currentSnapshot
	snapshot := cloneActivationSnapshot(*installed)
	generation := c.currentGeneration
	c.mu.Unlock()
	verifyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := c.VerifyActivation(verifyCtx, snapshot)
	cancel()
	if !c.mu.TryLock() {
		return
	}
	defer c.mu.Unlock()
	// An activation (including rollback to the same generation) replaces the
	// immutable snapshot. Never publish a result for the old incarnation.
	if c.currentSnapshot != installed || c.currentGeneration != generation || (c.prepared && snapshot.WebArtifacts == nil) || c.recoveryPending {
		return
	}
	if err != nil || ctx.Err() != nil {
		c.m4Runtime.Store(nil)
		return
	}
	c.storeM4Readback(&snapshot)
}

func (c *Controller) MonitorM4Readiness(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.m4Runtime.Store(nil)
			return
		case <-ticker.C:
			c.RefreshM4Readiness(ctx)
		}
	}
}

func (c *Controller) prepareWebSelector(ctx context.Context, target *ActivationSnapshot) error {
	if c.PrepareWeb == nil || c.ProxyRouting == nil || target.ProxyArtifacts != nil {
		return domain.ErrWebUnavailable
	}
	if err := c.ProxyRouting.Preflight(ctx); err != nil {
		return err
	}
	pin, err := c.PrepareWeb(ctx, target.Config, target.Generation)
	if err != nil {
		return err
	}
	if pin.Generation != target.Generation || !validWebSelectorPin(pin, *target.ProxyPlan) {
		return domain.ErrWebUnavailable
	}
	if target.WebArtifacts != nil && *target.WebArtifacts != pin {
		return errors.New("web prepared identity differs from saved selector")
	}
	target.WebArtifacts = &pin
	target.ArtifactHash, err = activationArtifactHash(*target)
	return err
}

func (c *Controller) storeM4Readback(snapshot *ActivationSnapshot) {
	state := &m4RuntimeIdentity{generation: snapshot.Generation, observed: time.Now()}
	if snapshot.WebArtifacts != nil {
		pin := *snapshot.WebArtifacts
		state.web = &pin
	} else {
		state.artifacts = *snapshot.ProxyArtifacts
	}
	c.m4Runtime.Store(state)
}

func (c *Controller) WebKernelAcceptance(g uint64) (domain.WebKernelReceipt, error) {
	state := c.m4Runtime.Load()
	if state == nil || state.web == nil || state.generation != g || time.Since(state.observed) >= 3*time.Second {
		return domain.WebKernelReceipt{}, domain.ErrWebUnavailable
	}
	return *state.web, nil
}

func validWebSelectorPin(pin domain.WebKernelReceipt, plan ProxySelectionPlan) bool {
	if !plan.Enabled || pin.Generation == 0 || pin.Generation != plan.Generation || pin.NamespaceInode == 0 || !domain.ValidGateInstanceID(pin.EngineInstanceID) || !domain.ValidGateInstanceID(pin.RuntimeEpoch) || !domain.ValidGateInstanceID(pin.PreparationID) {
		return false
	}
	for _, v := range []string{pin.BundleDigest, pin.DescriptorDigest} {
		b, e := hex.DecodeString(v)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != v {
			return false
		}
	}
	if pin.HTTPListener.Addr() != netip.MustParseAddr("127.0.0.1") || int(pin.HTTPListener.Port()) != plan.ListenHTTPPort || pin.HTTPSListener.IsValid() && (pin.HTTPSListener.Addr() != pin.HTTPListener.Addr() || int(pin.HTTPSListener.Port()) != plan.ListenHTTPSPort || pin.HTTPSListener == pin.HTTPListener) {
		return false
	}
	needsTLS := false
	for _, rule := range plan.Rules {
		if rule.Gate {
			for _, port := range m4TransportPorts(rule.GatePorts) {
				if port.First == 443 && port.Last == 443 {
					needsTLS = true
					continue
				}
				if port.First != 80 || port.Last != 80 {
					return false
				}
			}
		}
	}
	return needsTLS == pin.HTTPSListener.IsValid()
}

// RestoreAcceptedWeb keeps the exact accepted kernel plan, including M2 cache
// epoch and Admission composition. Only the process receipt is rebound.
func (c *Controller) RestoreAcceptedWeb(ctx context.Context, saved ActivationSnapshot) error {
	found := false
	for _, known := range c.WebRecoveryCandidates(saved.Generation) {
		if known.ArtifactHash == saved.ArtifactHash {
			found = true
			break
		}
	}
	if !found || saved.WebArtifacts == nil {
		return domain.ErrWebConflict
	}
	target, err := c.RebindWebSnapshot(ctx, saved)
	if err != nil {
		return err
	}
	return c.ApplySnapshotPrepared(ctx, target)
}

// RebindWebSnapshot is used by the outer routing WAL while its guard is
// closed. Verify the old complete snapshot before replacing its process pin.
func (c *Controller) RebindWebSnapshot(ctx context.Context, saved ActivationSnapshot) (ActivationSnapshot, error) {
	if saved.WebArtifacts == nil {
		return ActivationSnapshot{}, domain.ErrWebConflict
	}
	if _, err := CompileActivationSnapshot(saved); err != nil {
		return ActivationSnapshot{}, err
	}
	saved.WebArtifacts = nil
	var err error
	saved.ArtifactHash, err = activationArtifactHash(saved)
	if err != nil {
		return ActivationSnapshot{}, err
	}
	return c.PreflightSnapshot(ctx, saved)
}

// Both WAL sides are candidates only. Engine must also match Running and
// the independently persisted accepted descriptor before calling Apply.
func (c *Controller) WebRecoveryCandidates(g uint64) []ActivationSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []ActivationSnapshot
	for _, s := range []*ActivationSnapshot{c.currentSnapshot, c.recoverySnapshot} {
		if s != nil && s.Generation == g && s.WebArtifacts != nil {
			out = append(out, cloneActivationSnapshot(*s))
		}
	}
	return out
}
