package engine

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	configpkg "github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/session"
)

// GateService uses the authoritative M2 runtime. It owns no policy copy,
// session store, or independent firewall engine. Scope is the engine's own
// conntrack namespace/zone, not an untrusted value supplied over proxy IPC.
type GateService struct {
	WebAudit *WebAuditLog
	Runtime  *Runtime
	Scope    flow.Scope
	// RunningConfig returns a coherent Running config/version, never Candidate.
	RunningConfig func() (domain.Config, uint64)
	// InterceptionReady is supplied by verified kernel activation. Nil is OFF.
	InterceptionReady   func(uint64) bool
	ActivationArtifacts func(uint64) domain.RequestGateArtifacts
	// WebAcceptance reads the accepted, heartbeat-fresh web runtime in memory.
	// Nil disables the new gate. Preparation/activation owns this authority;
	// neither an IPC caller nor configuration alone may manufacture acceptance.
	WebAcceptance       func() (WebRuntimeAcceptance, error)
	WebReleases         *ReleaseLedger
	WebRuntimes         *WebRuntimeRegistry // installed once by the activation owner before serving
	RefreshWebKernel    func(context.Context)
	WebKernelAcceptance func(uint64) (WebKernelReceipt, error) // verified web-specific snapshot, never legacy readiness
	preparationMu       sync.RWMutex
	preparation         *domain.RequestGateRuntime
	instanceOnce        sync.Once
	instanceID          string
	instanceErr         error
	healthMu            sync.Mutex
	heartbeat           domain.RequestGateHeartbeat
	heartbeatAt         time.Time
	healthNow           func() time.Time
	// M4 connection/request records are engine-owned, bounded and never copied
	// into the proxy. They do not replace the M2 session store.
	gateMu            sync.Mutex
	gateConnections   map[string]gateConnectionRecord
	gateDecisions     map[string]gateDecisionRecord
	gateDecisionOrder *list.List
	gateOrdinaryOrder *list.List
	gateDecisionBytes int
	gateSequence      uint64
	MaxConnections    int
	MaxDecisions      int
	MaxEvidenceBytes  int
}

func (service *GateService) HandleGate(ctx context.Context, operation gateipc.Operation, payload json.RawMessage) (gateipc.Result, error) {
	if service != nil && service.RunningConfig != nil && (operation == gateipc.OpenConnection || operation == gateipc.EvaluateRequest) {
		current, _ := service.RunningConfig()
		if domain.EffectiveWebBackend(current) != domain.WebBackendLegacy {
			return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeEngineDown}
		}
	}
	switch operation {
	case gateipc.GateHealthPing:
		var heartbeat domain.RequestGateHeartbeat
		if err := json.Unmarshal(payload, &heartbeat); err != nil {
			return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
		}
		runtime, err := service.SyncProxy(ctx, heartbeat)
		if err != nil {
			return gateipc.Result{}, err
		}
		return gateipc.Result{Meta: gateipc.ResponseMeta{ConfigGeneration: runtime.ConfigGeneration, DecisionID: runtime.EngineInstanceID}, Data: runtime}, nil
	case gateipc.OpenConnection:
		var open domain.ProxyConnectionOpen
		if err := json.Unmarshal(payload, &open); err != nil {
			return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
		}
		decision, err := service.OpenConnection(ctx, open)
		if err != nil {
			return gateipc.Result{}, err
		}
		return gateipc.Result{Meta: gateipc.ResponseMeta{ConfigGeneration: decision.ConfigGeneration, DecisionID: decision.DecisionID}, Data: decision}, nil
	case gateipc.ReportRequestResult:
		var input domain.ProxyRequestResult
		if err := json.Unmarshal(payload, &input); err != nil {
			return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
		}
		receipt, err := service.ReportRequestResult(ctx, input)
		if err != nil {
			return gateipc.Result{}, err
		}
		return gateipc.Result{Meta: gateipc.ResponseMeta{ConfigGeneration: receipt.ConfigGeneration, DecisionID: receipt.DecisionID}, Data: receipt}, nil
	case gateipc.EvaluateRequest:
		var input domain.ProxyRequestEvaluation
		if err := json.Unmarshal(payload, &input); err != nil {
			return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
		}
		decision, err := service.EvaluateRequest(ctx, input)
		if err != nil {
			return gateipc.Result{}, err
		}
		return gateipc.Result{Meta: gateipc.ResponseMeta{ConfigGeneration: decision.ConfigGeneration, DecisionID: decision.DecisionID}, Data: decision}, nil
	default:
		return gateipc.Result{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
	}
}

// OpenConnection authorizes transport handling only. INSPECT_HTTP and DECRYPT
// do not authorize forwarding any HTTP request: T23 supplies that verdict.
func (service *GateService) OpenConnection(ctx context.Context, open domain.ProxyConnectionOpen) (domain.ProxyConnectionDecision, error) {
	if service == nil || service.Runtime == nil || service.Runtime.Store == nil {
		return domain.ProxyConnectionDecision{}, &gateipc.ProtocolError{Code: gateipc.CodeEngineDown}
	}
	if err := ctx.Err(); err != nil {
		return domain.ProxyConnectionDecision{}, err
	}
	if err := service.checkProxyRuntime(open.EngineInstanceID, open.ConfigGeneration); err != nil {
		return domain.ProxyConnectionDecision{}, err
	}
	client, upstream, err := validateGateOpen(open)
	if err != nil {
		return domain.ProxyConnectionDecision{}, &gateipc.ProtocolError{Code: gateipc.CodeMalformed}
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return domain.ProxyConnectionDecision{}, err
	}
	base := domain.ProxyConnectionDecision{
		DecisionID: hex.EncodeToString(random[:]), FailMode: domain.GateFailClose,
		Action: domain.TLSGateBlock, ReasonCode: "GATE_ENGINE_UNAVAILABLE",
		UpstreamIP: upstream.Addr().String(), UpstreamPort: int(upstream.Port()),
	}
	if *open.IsTLS {
		if host, err := configpkg.CanonicalTLSDomain(open.TLS.SNI); err == nil && !strings.HasPrefix(host, "*.") {
			base.UpstreamHost = host
		}
	}

	family := domain.FamilyIPv6
	if client.Addr().Is4() {
		family = domain.FamilyIPv4
	}
	tuple := domain.Tuple{
		Family: family, SrcIP: client.Addr(), SrcPort: client.Port(),
		DstIP: upstream.Addr(), DstPort: upstream.Port(), Protocol: 6,
	}
	// A generation switch may race conntrack lookup or policy evaluation. A
	// bounded retry keeps old ALLOW results from escaping after activation.
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return domain.ProxyConnectionDecision{}, err
		}
		program := service.Runtime.CurrentProgram()
		generation := program.Generation
		if generation == 0 || generation != service.Runtime.CurrentGeneration() {
			continue
		}
		decision := base
		decision.ConfigGeneration = generation
		linked, lookupErr := service.resolveProxySession(ctx, tuple)
		switch {
		case errors.Is(lookupErr, session.ErrAliasAmbiguous):
			decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
		case lookupErr == nil:
			decision.SessionID = linked.SessionID
			if policyTupleForSession(linked) != tuple || linked.State == domain.SessionClosed || linked.Revoked {
				decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
				break
			}
			policy, evaluateErr := service.Runtime.Evaluate(linked.SessionID)
			if evaluateErr != nil {
				decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
				break
			}
			if policy.ConfigVersion != generation {
				continue
			}
			current, ok := service.Runtime.Store.Get(linked.SessionID)
			if !ok || current.Revoked || current.State == domain.SessionClosed || current.EffectiveDecision == domain.DecisionDrop || current.EffectiveDecision == domain.DecisionReject {
				decision.ReasonCode = "GATE_POLICY_NOT_ALLOWED"
				break
			}
			view := connectivity.ViewFromTuple(tuple, current.SourceZone, current.DestinationZone)
			decision = service.decideGate(program, view, upstream, open, decision, policy.Action)
		case errors.Is(lookupErr, session.ErrSessionMissing):
			// Conntrack notifications may arrive after the proxy accepts a flow.
			// Use the same immutable first-match program, never a proxy matcher.
			sourceZone, destinationZone := program.InferZones(tuple)
			view := connectivity.ViewFromTuple(tuple, sourceZone, destinationZone)
			decision = service.decideGate(program, view, upstream, open, decision, program.Evaluate(view).Action)
		default:
			decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
		}
		// A new source block must outrank every cached or newly calculated ALLOW.
		if service.Runtime.gateSourceBlocked(client.Addr()) {
			decision.Action = domain.TLSGateBlock
			decision.ReasonCode = "GATE_POLICY_NOT_ALLOWED"
		}
		if service.Runtime.CurrentGeneration() == generation {
			if !service.rememberGateConnection(open, &decision) {
				decision.Action = domain.TLSGateBlock
				decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
			}
			return decision, nil
		}
	}
	base.ConfigGeneration = service.Runtime.CurrentGeneration()
	return base, nil // policy moved repeatedly; fail closed, never use stale ALLOW
}

func (service *GateService) decideGate(program connectivity.Program, view connectivity.View, upstream netip.AddrPort, open domain.ProxyConnectionOpen, decision domain.ProxyConnectionDecision, baseAction domain.Decision) domain.ProxyConnectionDecision {
	match := program.Evaluate(view)
	if baseAction != domain.DecisionAllow || match.Action != domain.DecisionAllow {
		decision.PolicyID = match.PolicyID
		decision.ReasonCode = "GATE_POLICY_NOT_ALLOWED"
		return decision
	}
	decision.PolicyID = match.PolicyID
	plan := connectivity.SelectRequestGate(program, view)
	if !plan.Enabled {
		decision.Action = domain.TLSGateBypass
		decision.ReasonCode = "GATE_NOT_REQUESTED"
		return decision
	}
	if plan.Generation != decision.ConfigGeneration || plan.PolicyID != match.PolicyID || !plan.FailMode.Valid() {
		decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
		return decision
	}
	decision.ProfileID = plan.ProfileID
	decision.FailMode = plan.FailMode
	if binding := plan.InboundTLSBinding; binding.Enabled() {
		host, err := configpkg.CanonicalTLSDomain(open.TLS.SNI)
		if !*open.IsTLS || open.TLSFailureCode != "" || err != nil || host != binding.InboundServerName {
			decision.ReasonCode = "TLS_INBOUND_SNI_MISMATCH"
			return decision
		}
		decision.InboundTLSBinding = binding
		decision.UpstreamHost = binding.UpstreamServerName
		if decision.UpstreamHost == "" {
			decision.UpstreamHost = binding.InboundServerName
		}
		decision.Action = domain.TLSGateDecrypt
		decision.ReasonCode = "GATE_INSPECTION_REQUIRED"
		return decision
	}
	if !*open.IsTLS {
		decision.Action = domain.TLSGateInspectHTTP
		decision.ReasonCode = "GATE_INSPECTION_REQUIRED"
		return decision
	}
	switch plan.TLSMode {
	case domain.TLSBypass:
		decision.Action = domain.TLSGateBypass
		decision.ReasonCode = "GATE_NOT_REQUESTED"
	case domain.TLSMetadata:
		decision.Action = domain.TLSGateMetadataOnly
		decision.ReasonCode = "GATE_NOT_REQUESTED"
	case domain.TLSDecrypt:
		if _, excluded := plan.MatchTLSExclusion(open.TLS.SNI, upstream); excluded {
			decision.Action = domain.TLSGateBypass
			decision.ReasonCode = "TLS_EXCLUSION"
		} else if open.TLSFailureCode != "" || open.TLS.SNI == "" {
			decision.ReasonCode = open.TLSFailureCode
			if decision.ReasonCode == "" {
				decision.ReasonCode = "TLS_SNI_UNAVAILABLE"
			}
			if plan.FailMode == domain.GateFailOpen {
				decision.Action = domain.TLSGateBypass
			}
		} else {
			decision.Action = domain.TLSGateDecrypt
			decision.ReasonCode = "GATE_INSPECTION_REQUIRED"
		}
	default:
		decision.ReasonCode = "GATE_ENGINE_UNAVAILABLE"
	}
	return decision
}

func validateGateOpen(open domain.ProxyConnectionOpen) (netip.AddrPort, netip.AddrPort, error) {
	if len(open.ConnectionID) != 32 || open.IsTLS == nil || !strings.EqualFold(open.Protocol, "tcp") || open.SourcePort < 1 || open.SourcePort > 65535 || open.OriginalPort < 1 || open.OriginalPort > 65535 {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("invalid connection identity or transport")
	}
	if _, err := hex.DecodeString(open.ConnectionID); err != nil {
		return netip.AddrPort{}, netip.AddrPort{}, err
	}
	source, sourceErr := netip.ParseAddr(open.SourceIP)
	destination, destinationErr := netip.ParseAddr(open.OriginalIP)
	if sourceErr != nil || destinationErr != nil {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("invalid connection address")
	}
	source, destination = source.Unmap(), destination.Unmap()
	if source.BitLen() != destination.BitLen() || source.IsUnspecified() || source.IsMulticast() || destination.IsUnspecified() || destination.IsMulticast() {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("invalid connection address family")
	}
	if len(open.TLS.SNI) > 253 || len(open.TLS.ALPN) > 256 {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("TLS metadata limit exceeded")
	}
	if !*open.IsTLS && (open.TLS.Available || open.TLS.Decrypted || open.TLS.SNI != "" || open.TLS.ALPN != "") {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("plain HTTP cannot claim TLS metadata")
	}
	if open.TLSFailureCode != "" {
		if !*open.IsTLS || open.TLSFailureCode != "TLS_CLIENTHELLO_TIMEOUT" && open.TLSFailureCode != "TLS_CLIENTHELLO_INVALID" || open.TLS.Available || open.TLS.SNI != "" || open.TLS.ALPN != "" {
			return netip.AddrPort{}, netip.AddrPort{}, errors.New("invalid TLS ClientHello failure code")
		}
	}
	return netip.AddrPortFrom(source, uint16(open.SourcePort)), netip.AddrPortFrom(destination, uint16(open.OriginalPort)), nil
}

func (r *Runtime) gateSourceBlocked(address netip.Addr) bool {
	r.mu.RLock()
	block, blocked := r.blocks[address.String()]
	r.mu.RUnlock()
	return blocked && block.ExpiresAt.After(time.Now())
}
