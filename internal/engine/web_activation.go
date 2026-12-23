package engine

import (
	"context"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

// WebKernelReceipt comes only from the local dataplane snapshot/readback owner.
// A legacy M4 interception Boolean or supervisor heartbeat cannot supply this
// receipt. Missing or stale controller readback fails closed.
type WebKernelReceipt = domain.WebKernelReceipt

// This callback must read the dataplane owner's bounded in-memory verified
// snapshot. It runs on the request/release path: no shell, disk or netlink I/O.
func (s *GateService) webKernelMatches(runtime bridge.RuntimeBinding, a WebRuntimeAcceptance) bool {
	if s.WebKernelAcceptance == nil || a.preparationID == "" || a.descriptorDigest == "" {
		return false
	}
	proof, err := s.WebKernelAcceptance(uint64(runtime.Generation))
	return err == nil && proof.EngineInstanceID == runtime.EngineInstanceID && proof.Generation == uint64(runtime.Generation) && proof.RuntimeEpoch == runtime.RuntimeEpoch && proof.PreparationID == a.preparationID && proof.DescriptorDigest == a.descriptorDigest && proof.BundleDigest == a.BundleDigest && proof.NamespaceInode == a.NamespaceInode && proof.HTTPListener == a.HTTPListener && proof.HTTPSListener == a.HTTPSListener
}

func (s *GateService) verifyPublishedWeb(ctx context.Context, p WebPreparation, digest string) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.Runtime == nil || s.RunningConfig == nil || s.WebKernelAcceptance == nil || s.Scope != p.Expected.Scope {
		return domain.ErrWebUnavailable
	}
	g := uint64(p.Supervisor.Generation)
	if s.checkProxyRuntime(p.Supervisor.EngineInstanceID, g) != nil {
		return domain.ErrWebUnavailable
	}
	c, version := s.RunningConfig()
	if version != g || !domain.UsesWebInspection(c) || c.RequestGate.WebInspection == nil {
		return domain.ErrWebUnavailable
	}
	if p.CandidateDigest != "" {
		hash, err := configWebDigest(c)
		if err != nil || hash != p.CandidateDigest {
			return domain.ErrWebConflict
		}
	}
	w := c.RequestGate.WebInspection
	if w.BundleID != p.Expected.BundleID || uint32(w.MaxActiveRequests) != p.MaxActive || uint32(w.MaxPendingJobs) != p.MaxPending || uint64(w.MaxRawBytesTotal) != p.MaxRawBytes || uint64(w.MaxDecodedBytesTotal) != p.MaxDecodedBytes {
		return domain.ErrWebUnavailable
	}
	for _, component := range p.Components {
		if component.Kind == "NATIVE" && int(component.Processes) != w.WorkerProcesses {
			return domain.ErrWebUnavailable
		}
	}
	program := s.Runtime.CurrentProgram()
	plan, err := connectivity.CompileWebPlan(c, program, g)
	if err != nil {
		return domain.ErrWebUnavailable
	}
	profiles := map[string]bool{}
	for _, binding := range plan.Policies {
		profiles[binding.ProfileDigest] = true
		if _, ok := p.Expected.ProfileRules[binding.ProfileDigest]; !ok {
			return domain.ErrWebUnavailable
		}
	}
	if len(profiles) != len(p.Expected.ProfileRules) {
		return domain.ErrWebUnavailable
	}
	gate := domain.EffectiveRequestGateConfig(c)
	if p.Expected.HTTPReady && int(p.Expected.HTTPListener.Port()) != gate.ListenHTTPPort || p.Expected.TLSReady && int(p.Expected.HTTPSListener.Port()) != gate.ListenHTTPSPort {
		return domain.ErrWebUnavailable
	}
	tlsRequired, err := webTLSRequired(plan, program)
	if err != nil || tlsRequired != p.Expected.TLSReady || (tlsRequired && !validWebHash(p.CAFingerprint)) {
		return domain.ErrWebUnavailable
	}
	a := p.Expected
	a.preparationID, a.descriptorDigest = p.ID, digest
	if !s.webKernelMatches(p.Supervisor, a) || s.Runtime.CurrentGeneration() != g || ctx.Err() != nil {
		return domain.ErrWebUnavailable
	}
	return nil
}

// These are local activation seams (F65/F17), not IPC operations. They recheck
// Running, the compiled plan and a web-specific kernel receipt before changing
// commands/accepted health. Release-ledger publication and durable coordinator
// finalization remain separate steps; these methods never open that barrier.
func (s *GateService) ActivateWebPreparation(ctx context.Context, id string) error {
	if s == nil {
		return domain.ErrWebUnavailable
	}
	p, digest, err := s.WebRuntimes.prepared(id)
	if err != nil {
		return err
	}
	if err = s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	return s.WebRuntimes.requestActivation(id, digest)
}
func (s *GateService) AcceptWebPreparation(ctx context.Context, id string) error {
	if s == nil {
		return domain.ErrWebUnavailable
	}
	p, digest, err := s.WebRuntimes.prepared(id)
	if err != nil {
		return err
	}
	if err = s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	return s.WebRuntimes.accept(id, digest)
}
