package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
	web "github.com/kltngfw/ngfw/internal/webinspection/runtime"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// WebDeployment is supplied by the local installation. Candidate settings
// select profiles and limits; only the installation selects paths and OS IDs.
type WebDeployment struct {
	TLS                                                         *web.SquidTLSIdentity
	StateDir                                                    string
	BundleRoot, StageRoot, SocketRoot, CgroupParent, GateSocket string
	Bundle                                                      web.BundlePin
	DaemonPath, DaemonSHA256                                    string
	Daemon, Squid, Native                                       web.ProcessLimits
	Capacity                                                    *web.WorkerCapacity
	Start                                                       web.SquidStartConfig
	Internal                                                    netip.AddrPort
}

type PreparedWebGeneration struct {
	Resources  *web.GenerationResources
	Inputs     *web.WebStageInputs
	Process    *web.SupervisorProcess
	ID, Digest string
}

// Close is used after revocation or failed preparation. Do not unlink the
// inputs while the process still has outstanding cleanup.
func (p *PreparedWebGeneration) Close(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if p.Process != nil {
		if err := p.Process.Close(ctx); err != nil {
			return err
		}
	}
	if err := p.Inputs.Close(); err != nil {
		return err
	}
	if p.Resources != nil {
		return p.Resources.Close()
	}
	return nil
}

// PrepareWebGeneration derives all policy-visible data from the same compiled
// program used by M2. It returns a single ownership handle even on partial
// failure so the caller can retry cleanup of only this generation.
func (s *GateService) PrepareWebGeneration(ctx context.Context, c domain.Config, program connectivity.Program, d WebDeployment) (*PreparedWebGeneration, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.WebRuntimes == nil || !domain.UsesWebInspection(c) {
		return nil, domain.ErrWebUnavailable
	}
	plan, err := connectivity.CompileWebPlan(c, program, program.Generation)
	if err != nil {
		return nil, err
	}
	if len(plan.Policies) == 0 || d.Bundle.ID != plan.BundleID {
		return nil, domain.ErrWebConflict
	}
	tlsRequired, err := webTLSRequired(plan, program)
	if err != nil {
		return nil, err
	}
	if len(gateInboundTLS(c)) > 0 || tlsRequired && d.TLS == nil {
		return nil, domain.ErrWebUnavailable
	}
	w := c.RequestGate.WebInspection
	gate := domain.EffectiveRequestGateConfig(c)
	distinct := map[string]bool{}
	for _, policy := range plan.Policies {
		distinct[policy.ProfileID] = true
	}
	var profiles []domain.WebProfile
	for _, profile := range w.Profiles {
		if distinct[profile.ID] {
			profiles = append(profiles, profile)
		}
	}
	if len(profiles) != len(distinct) {
		return nil, domain.ErrWebConflict
	}
	bundle, err := web.LoadWebBundle(ctx, d.BundleRoot, d.Bundle)
	if err != nil {
		return nil, err
	}
	_, squid, err := bundle.Artifact("bin/squid")
	if err != nil {
		return nil, err
	}
	instance, err := s.engineInstance()
	if err != nil {
		return nil, err
	}
	epoch, err := webID()
	if err != nil {
		return nil, err
	}
	worker, err := webID()
	if err != nil {
		return nil, err
	}
	id, err := webID()
	if err != nil {
		return nil, err
	}
	binding := bridge.RuntimeBinding{EngineInstanceID: instance, RuntimeEpoch: epoch, WorkerEpoch: worker, Generation: bridge.Uint64(plan.Generation)}
	http := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(gate.ListenHTTPPort))
	limits := waf.WorkerLimits{HeaderBytes: gate.MaxHeaderBytes, URLBytes: gate.MaxURLBytes, DecodedBytes: gate.MaxDecompressedBodyBytes}
	owner := &PreparedWebGeneration{ID: id}
	fail := func(e error) (*PreparedWebGeneration, error) {
		cleanup, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		return owner, errors.Join(e, owner.Close(cleanup))
	}
	processLimits := []web.ProcessLimits{d.Daemon, d.Squid}
	for i := 0; i < w.WorkerProcesses; i++ {
		processLimits = append(processLimits, d.Native)
	}
	ceiling := d.Daemon
	ceiling.MemoryBytes, ceiling.PIDs, ceiling.CPUQuotaMicros = 0, 0, 0
	for _, l := range processLimits {
		if l.Validate() != nil || l.CPUPeriodMicros != ceiling.CPUPeriodMicros {
			return fail(web.ErrResource)
		}
		ceiling.MemoryBytes += l.MemoryBytes
		ceiling.PIDs += l.PIDs
		ceiling.CPUQuotaMicros += l.CPUQuotaMicros
	}
	owner.Resources, err = web.ReserveGeneration(d.CgroupParent, d.Capacity, ceiling, processLimits)
	if err != nil {
		return fail(err)
	}
	parentDev, parentIno, err := owner.Resources.ParentIdentity()
	if err != nil {
		return fail(err)
	}
	d.CgroupParent = owner.Resources.Path()
	// The outer allocation accounts for every process once across generations.
	// The launcher and daemon use independent budgets inside this subtree.
	daemonCapacity, err := web.NewWorkerCapacity(web.WorkerCapacityUsage{Workers: 1, MemoryBytes: d.Daemon.MemoryBytes, PIDs: uint64(d.Daemon.PIDs)})
	if err != nil {
		return fail(err)
	}
	owner.Inputs, err = web.PrepareWebStageInputs(ctx, bundle, d.SocketRoot, d.Start.GID, profiles, w.WorkerProcesses, limits, d.Native)
	if err != nil {
		return fail(err)
	}
	inputs := owner.Inputs
	expected := WebRuntimeAcceptance{Peers: []bridge.RuntimeBinding{binding}, Scope: s.Scope, NamespaceInode: d.Start.NamespaceInode, HTTPListener: http, HTTPReady: true, BundleID: plan.BundleID, BundleDigest: d.Bundle.ManifestSHA256, ProfileRules: inputs.Rules}
	p := WebPreparation{GroupPath: d.CgroupParent, GroupParentDev: parentDev, GroupParentIno: parentIno, ID: id, Supervisor: binding, Expected: expected, MaxActive: uint32(w.MaxActiveRequests), MaxPending: uint32(w.MaxPendingJobs), MaxRawBytes: uint64(w.MaxRawBytesTotal), MaxDecodedBytes: uint64(w.MaxDecodedBytesTotal)}
	var https netip.AddrPort
	var tls *web.SquidTLSIdentity
	if tlsRequired {
		tls = d.TLS
		https = netip.AddrPortFrom(http.Addr(), uint16(gate.ListenHTTPSPort))
		p.Expected.TLSReady, p.Expected.HTTPSListener = true, https
		p.CAFingerprint = tls.Fingerprint
	}
	for _, kind := range []string{"SQUID", "BROKER", "ICAP", "NATIVE"} {
		digest, count := d.DaemonSHA256, uint32(1)
		switch kind {
		case "SQUID":
			digest = squid.SHA256
		case "NATIVE":
			digest, count = d.Bundle.ManifestSHA256, uint32(w.WorkerProcesses)
		}
		p.Components = append(p.Components, control.Component{Kind: kind, Epoch: worker, ArtifactDigest: digest, Processes: count, Ready: count})
	}
	endpoint := inputs.ICAP.Addr().(*net.TCPAddr).AddrPort()
	b := web.SupervisorBootstrap{Version: 1, BundleRoot: d.BundleRoot, Bundle: d.Bundle, StageRoot: d.StageRoot, SocketRoot: d.SocketRoot, CgroupParent: d.CgroupParent, GateSocket: d.GateSocket, SquidStart: d.Start, SquidResources: d.Squid, Native: inputs.Native,
		Capacity: web.WorkerCapacityUsage{Workers: uint32(1 + w.WorkerProcesses), MemoryBytes: d.Squid.MemoryBytes + uint64(w.WorkerProcesses)*d.Native.MemoryBytes, PIDs: uint64(d.Squid.PIDs) + uint64(w.WorkerProcesses)*uint64(d.Native.PIDs)},
		Body:     body.BudgetLimits{Active: w.MaxActiveRequests, PerClient: w.MaxPerClientRequests, RawBytes: p.MaxRawBytes, DecodedBytes: p.MaxDecodedBytes},
		HTTP:     web.SquidHTTPConfig{Runtime: binding, HTTP: http, HTTPS: https, TLS: tls, TLSRequired: tlsRequired, Internal: d.Internal, ICAP: endpoint, BridgeSocket: inputs.Bridge.Addr().String(), ConntrackZone: s.Scope.ConntrackZone, HeaderBytes: gate.MaxHeaderBytes, BodyBytes: gate.MaxRawBodyBytes, ReadAheadBytes: gate.MaxHeaderBytes + 1, ICAPConnections: w.MaxActiveRequests, RequestTimeoutSeconds: (gate.RequestTimeoutMillis + 999) / 1000},
		Services: web.BootstrapServices{Connections: gate.MaxConcurrentRequests, Requests: w.MaxActiveRequests, Workers: w.MaxActiveRequests, Pending: w.MaxPendingJobs, NativePending: w.MaxPendingJobs, NativeTimeoutMS: w.NativeTimeoutMS, RequestTimeoutMS: gate.RequestTimeoutMillis, StartupTimeoutMS: 30000, Limits: icap.Limits{ServiceURI: "icap://" + endpoint.String() + "/sentinel/reqmod/v1", HTTPHeaderBytes: gate.MaxHeaderBytes, HTTPHeaderFields: gate.MaxHeaderCount, BodyBytes: gate.MaxRawBodyBytes}}}
	launch := web.DaemonLaunchConfig{Binary: d.DaemonPath, SHA256: d.DaemonSHA256, CgroupParent: d.CgroupParent, Resources: d.Daemon, Capacity: daemonCapacity, Bridge: inputs.Bridge, ICAP: inputs.ICAP}
	owner.Process, owner.Digest, err = s.PrepareWebDaemon(ctx, launch, c, p, b)
	if err != nil {
		return fail(err)
	}
	inputs.Bridge.Close()
	inputs.ICAP.Close()
	return owner, nil
}

// The listener selection is checked again against Running before publication.
func webTLSRequired(plan connectivity.WebPlan, program connectivity.Program) (bool, error) {
	tlsRequired := false
	for id := range plan.Policies {
		selected, ok := program.CompiledRequestGateForPolicy(id)
		if !ok {
			return false, domain.ErrWebConflict
		}
		for _, port := range selected.TCPPorts() {
			switch {
			case port.First == 80 && port.Last == 80:
			case port.First == 443 && port.Last == 443:
				tlsRequired = true
			default:
				return false, domain.ErrWebUnsupported
			}
		}
	}
	return tlsRequired, nil
}
