package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	web "github.com/kltngfw/ngfw/internal/webinspection/runtime"
)

// PrepareWebDaemon starts, registers and prepares one daemon. The caller owns
// the returned process and the original listeners. A handle returned alongside
// an error retains ownership if cleanup must be retried.
func (s *GateService) PrepareWebDaemon(ctx context.Context, launch web.DaemonLaunchConfig, candidate domain.Config, p WebPreparation, b web.SupervisorBootstrap) (*web.SupervisorProcess, string, error) {
	if s == nil || s.WebRuntimes == nil || ctx == nil || ctx.Err() != nil {
		return nil, "", domain.ErrWebUnavailable
	}
	if len(b.Native) == 0 || len(b.Native) > 16 || b.Bundle.ID != p.Expected.BundleID || b.Bundle.ManifestSHA256 != p.Expected.BundleDigest {
		return nil, "", domain.ErrWebConflict
	}
	cfgDigest, err := configWebDigest(candidate)
	if err != nil || !domain.RequiresWebRuntime(candidate) || candidate.RequestGate.WebInspection == nil {
		return nil, "", domain.ErrWebConflict
	}
	p.CandidateDigest = cfgDigest
	bundle, err := web.LoadWebBundle(ctx, b.BundleRoot, b.Bundle)
	if err != nil {
		return nil, "", err
	}
	for _, n := range b.Native {
		prepared, e := web.RenderNativeProfile(bundle, n.Profile, n.Limits)
		if e != nil {
			return nil, "", e
		}
		if p.Expected.ProfileRules[prepared.ProfileDigest] != prepared.RulesDigest {
			return nil, "", domain.ErrWebConflict
		}
	}
	process, err := web.StartSupervisorProcess(ctx, launch)
	if err != nil {
		return process, "", err
	}
	digest, err := s.stageWebDaemon(ctx, process, p, b)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		return process, "", errors.Join(err, process.Close(cleanup))
	}
	return process, digest, nil
}

// stageWebDaemon consumes a process launched by the local preparation owner.
// The caller keeps ownership of the process and its listeners on every return.
// The registration is provisional until the actual daemon reports PREPARED.
func (s *GateService) stageWebDaemon(ctx context.Context, process *web.SupervisorProcess, p WebPreparation, b web.SupervisorBootstrap) (string, error) {
	if s == nil || s.WebRuntimes == nil || process == nil || ctx == nil || ctx.Err() != nil {
		return "", domain.ErrWebUnavailable
	}
	parent, child, err := process.Identity()
	if err != nil {
		return "", err
	}
	p = cloneWebPreparation(p)
	p.Peer = child
	a := p.Expected
	if !validWebPreparation(p) || a.Scope != s.Scope || !a.HTTPReady || a.TLSReady != b.HTTP.TLSRequired || a.HTTPSListener != b.HTTP.HTTPS || a.TLSReady && (b.HTTP.TLS == nil || b.HTTP.TLS.Fingerprint != p.CAFingerprint) || b.HTTP.Runtime != p.Supervisor || b.HTTP.HTTP != a.HTTPListener || b.SquidStart.NamespaceInode != a.NamespaceInode || b.Bundle.ID != a.BundleID || b.Bundle.ManifestSHA256 != a.BundleDigest || b.Body.Active != int(p.MaxActive) || b.Body.RawBytes != p.MaxRawBytes || b.Body.DecodedBytes != p.MaxDecodedBytes || b.Services.Requests != int(p.MaxActive) || len(b.Native) != len(a.ProfileRules) {
		return "", domain.ErrWebConflict
	}
	b.Parent = parent
	b.Control = web.ControlPreparation{Runtime: p.Supervisor, PreparationID: p.ID, Components: p.Components, HTTPReady: true, TLSReady: a.TLSReady, CAFingerprint: p.CAFingerprint}
	if err = b.Validate(); err != nil {
		return "", err
	}
	seen := make(map[string]bool, len(b.Native))
	total := 0
	for _, profile := range b.Native {
		key := domain.WebProfileDigest(b.Bundle.ID, profile.Profile)
		if _, ok := a.ProfileRules[key]; !ok || seen[key] {
			return "", domain.ErrWebConflict
		}
		seen[key] = true
		total += profile.Count
	}
	for _, component := range p.Components {
		if component.Kind == "NATIVE" && int(component.Processes) != total {
			return "", domain.ErrWebConflict
		}
	}
	if b.Services.NativePending > int(p.MaxPending) {
		return "", domain.ErrWebConflict
	}
	r := s.WebRuntimes
	digest, err := r.Stage(p)
	if err != nil {
		return "", err
	}
	b.Control.DescriptorDigest = digest
	if err = process.Bootstrap(ctx, b); err == nil {
		err = r.waitWebPhase(ctx, p.ID, digest, "PREPARE", "PREPARED", 35*time.Second)
	}
	if err != nil {
		// A late cleanup must never remove a replacement or an accepted record.
		r.mu.Lock()
		if v := r.staged; v != nil && v.digest == digest && v.preparation.Peer == child {
			r.staged = nil
		}
		r.mu.Unlock()
		return "", err
	}
	return digest, nil
}

func (r *WebRuntimeRegistry) waitWebPhase(ctx context.Context, id, digest, command, phase string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		r.mu.Lock()
		v := r.staged
		valid := v != nil && v.preparation.ID == id && v.digest == digest && !v.poisoned && v.command == command
		ready := valid && r.healthy(v, phase)
		r.mu.Unlock()
		if !valid {
			return domain.ErrWebConflict
		}
		if ctx.Err() != nil {
			return errors.Join(domain.ErrWebUnavailable, ctx.Err())
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(domain.ErrWebUnavailable, ctx.Err())
		case <-tick.C:
		}
	}
}

// AfterActivateWeb is called after inspection lifecycle configuration succeeds.
// The release barrier belongs to transaction finalization.
func (s *GateService) AfterActivateWeb(ctx context.Context, c domain.Config, g uint64) error {
	if !domain.RequiresWebRuntime(c) {
		return nil
	}
	if s == nil || ctx == nil || s.WebRuntimes == nil {
		return domain.ErrWebUnavailable
	}
	r := s.WebRuntimes
	r.mu.Lock()
	v := r.staged
	if v == nil || uint64(v.preparation.Supervisor.Generation) != g {
		r.mu.Unlock()
		return domain.ErrWebConflict
	}
	p, digest := cloneWebPreparation(v.preparation), v.digest
	r.mu.Unlock()
	// Running now owns the new backend. A v1 sync will return OFF even
	// after the nonce-bound handoff descriptor is released.
	if prepared, ok := s.preparedRuntime(); ok && !prepared.Config.Enabled && prepared.ConfigGeneration == g {
		running, version := s.RunningConfig()
		if version != g || !domain.RequiresWebRuntime(running) {
			return domain.ErrWebConflict
		}
		s.endLegacyHandoff(prepared.PreparationID)
	}
	if err := s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	if err := r.requestActivation(p.ID, digest); err != nil {
		return err
	}
	if err := r.waitWebPhase(ctx, p.ID, digest, "ACTIVATE", "ACTIVE", 5*time.Second); err != nil {
		return err
	}
	return s.verifyPublishedWeb(ctx, p, digest)
}

// DrainWebGeneration closes the ledger before issuing the authenticated reap
// directive. Failure retains the barrier for reconciliation. Completion proves
// no old connector can write; final publication remains a separate transaction.
func (s *GateService) DrainWebGeneration(ctx context.Context, next uint64) (WebBarrier, error) {
	if s == nil || ctx == nil || s.WebReleases == nil || s.WebRuntimes == nil {
		return WebBarrier{}, domain.ErrWebUnavailable
	}
	return s.drainWebGeneration(ctx, next, nil)
}

func (s *GateService) drainWebGeneration(ctx context.Context, next uint64, owner *drainOwner) (WebBarrier, error) {
	ledger, r := s.WebReleases, s.WebRuntimes
	barrier, err := ledger.BeginBarrier(ctx, next)
	if err != nil {
		return barrier, err
	}
	// A retry after the old daemon has already exited reuses only the same
	// completed barrier; never wait for a second ACK from that dead process.
	ledger.mu.Lock()
	completed := ledger.barrier != nil && *ledger.barrier == barrier && ledger.barrierComplete
	ledger.mu.Unlock()
	if completed {
		return barrier, nil
	}
	r.mu.Lock()
	v := r.accepted
	if v == nil {
		r.mu.Unlock()
		return barrier, ledger.CompleteBarrier(ctx, barrier, nil)
	}
	if v.poisoned || uint64(v.preparation.Supervisor.Generation) != barrier.Previous || len(v.preparation.Expected.Peers) != 1 || v.preparation.Expected.Peers[0] != v.preparation.Supervisor || (v.barrierID != "" && v.barrierID != barrier.ID) {
		r.mu.Unlock()
		return barrier, domain.ErrWebConflict
	}
	v.command, v.barrierID = "QUIESCE", barrier.ID
	peer := v.preparation.Supervisor
	var exited <-chan struct{}
	if owner != nil && owner.id == v.preparation.ID && owner.digest == v.digest {
		exited = owner.exited
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		r.mu.Lock()
		valid := r.accepted == v && !v.poisoned && v.barrierID == barrier.ID && v.command == "QUIESCE"
		age := r.now().Sub(v.received)
		reaped := valid && age >= 0 && age < gateHeartbeatTTL && v.beat.Phase == "QUIESCED" && v.beat.ReapedBarrier == barrier.ID
		r.mu.Unlock()
		if !valid {
			return barrier, domain.ErrWebConflict
		}
		if reaped {
			return barrier, ledger.CompleteBarrier(ctx, barrier, []WebDrainReceipt{{Runtime: peer, BarrierID: barrier.ID, Quiesced: true}})
		}
		select {
		case <-ctx.Done():
			return barrier, fmt.Errorf("waiting for Web Inspection generation %d to quiesce: %w", barrier.Previous, ctx.Err())
		case <-exited:
			return barrier, s.finishExitedWeb(ctx, barrier, v, owner)
		case <-tick.C:
		}
	}
}

// PreparedWebSelector runs inside dataplane preflight. Only previously staged
// resources can satisfy it; it does not wait for a process or read Running.
func (s *GateService) PreparedWebSelector(ctx context.Context, c domain.Config, g uint64) (WebKernelReceipt, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.WebRuntimes == nil || s.WebReleases == nil {
		return WebKernelReceipt{}, domain.ErrWebUnavailable
	}
	hash, err := configWebDigest(c)
	if err != nil {
		return WebKernelReceipt{}, err
	}
	l := s.WebReleases
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.barrier == nil || l.barrier.Next != g || !l.barrierComplete {
		return WebKernelReceipt{}, ErrWebRelease
	}
	r := s.WebRuntimes
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.staged
	if v == nil || v.command != "PREPARE" || !r.healthy(v, "PREPARED") {
		return WebKernelReceipt{}, domain.ErrWebUnavailable
	}
	p := v.preparation
	if p.CandidateDigest != hash || uint64(p.Supervisor.Generation) != g || p.Supervisor.EngineInstanceID != l.engine {
		return WebKernelReceipt{}, domain.ErrWebConflict
	}
	return WebKernelReceipt{EngineInstanceID: l.engine, RuntimeEpoch: p.Supervisor.RuntimeEpoch, PreparationID: p.ID, DescriptorDigest: v.digest, Generation: g, BundleDigest: p.Expected.BundleDigest, NamespaceInode: p.Expected.NamespaceInode, HTTPListener: p.Expected.HTTPListener, HTTPSListener: p.Expected.HTTPSListener}, nil
}
