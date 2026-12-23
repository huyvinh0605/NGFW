package engine

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// RequestGateHealth reports only facts the engine can currently verify. In
// particular, a configured gate is down until the production proxy reports
// live listeners/workers through a trusted, generation-bound heartbeat.
func (s *RuntimeServiceAdapter) RequestGateHealth(ctx context.Context) (domain.RequestGateHealth, error) {
	if err := ctx.Err(); err != nil {
		return domain.RequestGateHealth{}, err
	}
	if s == nil || s.Runtime == nil || s.Config == nil {
		return domain.RequestGateHealth{}, errors.New("request-gate runtime unavailable")
	}
	health := domain.RequestGateHealth{
		Status: "disabled", Generation: s.Runtime.CurrentGeneration(),
		Counters: map[string]uint64{
			"intercepted": 0, "bypassed": 0, "decrypted": 0,
			"request_allowed": 0, "request_blocked": 0,
			"fail_open": 0, "fail_close": 0, "inspection_timeout": 0,
			"queue_rejected": 0, "tls_handshake_fail": 0,
			"upstream_verify_fail": 0, "body_limit": 0,
			"decompression_limit":       0,
			"upstream_mtls_unsupported": 0, "upstream_handshake_fail": 0, "result_report_fail": 0,
		}, UpdatedAt: time.Now().UTC(),
	}
	running, version := s.Config.RunningSnapshot()
	health.Enabled = domain.UsesM4(running)
	if domain.UsesWebInspection(running) {
		health.Counters = nil // V1 PCAP counters are not measurements of the WAF.
		health.Backend, health.Status, health.FailureCode = domain.WebBackendSquid, "down", string(domain.ErrWebUnavailable)
		if running.RequestGate.WebInspection != nil {
			health.WorkersTotal = running.RequestGate.WebInspection.WorkerProcesses
		}
		if s.Gate != nil && version.Version == health.Generation {
			s.Gate.populateWebHealth(&health)
		}
		return health, nil
	}
	if health.Enabled {
		health.Status = "down"
		health.WorkersTotal = running.RequestGate.WithDefaults().WorkerCount
	}
	beat, observed, fresh := s.Gate.observedHealth(running, health.Generation)
	if fresh {
		health.ProxyReachable = true
		health.UpdatedAt = observed
		health.FailureCode = beat.FailureCode
		for key, count := range beat.Counters {
			health.Counters[key] = count
		}
		if health.Enabled && s.Gate.interceptionReady(health.Generation) {
			health.HTTPListenerReady, health.HTTPSListenerReady = beat.HTTPListenerReady, beat.HTTPSListenerReady
			health.CALoaded = beat.CALoaded
			health.WorkersReady, health.QueueDepth = beat.WorkersReady, beat.QueueDepth
			health.WorkersIdle, health.WorkersBusy, health.WorkersRecovering = beat.WorkersIdle, beat.WorkersBusy, beat.WorkersRecovering
			health.PCAPBytes, health.BuilderBytes = beat.PCAPBytes, beat.BuilderBytes
			health.HeldHTTPBytes, health.PeakHeldHTTPBytes = beat.HeldHTTPBytes, beat.PeakHeldHTTPBytes
			health.PeakPCAPBytes, health.PeakBuilderBytes = beat.PeakPCAPBytes, beat.PeakBuilderBytes
			health.ActiveConnections, health.ActiveRequests = beat.ActiveConnections, beat.ActiveRequests
			health.Status = "degraded"
			if beat.HTTPListenerReady && beat.HTTPSListenerReady && beat.WorkersReady == health.WorkersTotal && (!gateRequiresCA(running) || beat.CALoaded) && beat.FailureCode == "" {
				health.Status = "healthy"
			}
		}
	}
	return health, nil
}

func (s *RuntimeServiceAdapter) RequestGateCapabilities(ctx context.Context) (domain.RequestGateCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return domain.RequestGateCapabilities{}, err
	}
	health, _ := s.RequestGateHealth(ctx)
	web := domain.WebSchemaCapabilities()
	if s != nil && s.webActivation != nil {
		web.Installed = true
		web.TLSConfigured = s.webActivation.deployment.TLS != nil
	}
	caps := domain.RequestGateCapabilities{
		Web:       &web,
		Supported: true, ProductionReady: health.Status == "healthy",
		HTTPVersions: []string{"HTTP/1.1", "HTTP/2"},
		ConnectionActions: []domain.TLSGateAction{
			domain.TLSGateBypass, domain.TLSGateMetadataOnly,
			domain.TLSGateInspectHTTP, domain.TLSGateDecrypt, domain.TLSGateBlock,
		},
		FailModes:         []domain.GateFailMode{domain.GateFailOpen, domain.GateFailClose},
		Limits:            domain.DefaultRequestGateConfig(),
		RuntimeIPCVersion: domain.RuntimeIPCProtocolVersion,
		BuildVersion:      runtimeBuildVersion(),
		Limitations: []string{
			"Transparent interception supports IPv4 TCP; TCP/80 is plaintext HTTP and other explicit TCP gate ports are TLS",
			"Readiness requires verified kernel activation and fresh generation-bound proxy observations",
			"HTTP/3 and ECH decryption are unsupported",
			"CONNECT and WebSocket Upgrade are rejected before forwarding; WebSocket frames are not inspected",
			"Upstream mTLS impersonation and response-body scanning are unsupported",
		},
	}
	if s != nil && s.Config != nil && domain.UsesWebInspection(s.Config.Running()) {
		caps.Backend, caps.Supported = domain.WebBackendSquid, s.webActivation != nil
		web.RuntimeReady = health.Status == "healthy"
		web.Reason = health.FailureCode
		caps.ConnectionActions = []domain.TLSGateAction{domain.TLSGateInspectHTTP, domain.TLSGateBlock}
		caps.HTTPVersions = []string{"HTTP/1.1"}
		caps.Limitations = []string{"Web inspection supports IPv4 HTTP/1.1. Inbound certificate bindings, HTTP/2 and partial body forwarding are unavailable."}
		if health.HTTPSListenerReady && health.Status == "healthy" {
			caps.ConnectionActions = append(caps.ConnectionActions, domain.TLSGateDecrypt, domain.TLSGateBypass, domain.TLSGateMetadataOnly)
		} else {
			caps.Limitations = append(caps.Limitations, "HTTPS requires an active, verified SSL Bump listener")
		}
	}
	return caps, nil
}

func (s *RuntimeServiceAdapter) ListRequestGateEvidence(ctx context.Context, after uint64, limit int) (domain.RequestGateEvidencePage, error) {
	if err := ctx.Err(); err != nil {
		return domain.RequestGateEvidencePage{}, err
	}
	if s == nil || s.Gate == nil {
		return domain.RequestGateEvidencePage{}, errors.New("request-gate service unavailable")
	}
	return s.Gate.ListRequestGateEvidence(after, limit), nil
}

func (s *GateService) populateWebHealth(h *domain.RequestGateHealth) {
	l, r := s.WebReleases, s.WebRuntimes
	if r == nil || l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.accepted
	if v == nil || uint64(v.preparation.Supervisor.Generation) != h.Generation || !r.healthy(v, "ACTIVE") || v.command != "ACTIVATE" {
		return
	}
	b := v.beat
	h.UpdatedAt = v.received
	h.ProxyReachable = true
	h.Status = "degraded"
	a := v.preparation.Expected
	a.preparationID, a.descriptorDigest = v.preparation.ID, v.digest
	if _, ok := l.peers[b.Runtime]; !ok || l.generation != h.Generation || l.barrier != nil || !s.webKernelMatches(b.Runtime, a) {
		return
	}
	h.HTTPListenerReady = b.HTTPReady
	h.HTTPSListenerReady = b.TLSReady
	h.CALoaded = b.CAFingerprint != ""
	h.ActiveRequests = int(b.ActiveRequests)
	h.QueueDepth = int(b.PendingJobs)
	h.HeldHTTPBytes = int(b.RawBytes)
	for _, c := range b.Components {
		if c.Kind == "NATIVE" {
			h.WorkersReady = int(c.Ready)
		}
	}
	if h.WorkersReady == h.WorkersTotal && h.HTTPListenerReady == a.HTTPReady && h.HTTPSListenerReady == a.TLSReady {
		h.Status = "healthy"
		h.FailureCode = ""
	}
}
