package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/session"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	webgate "github.com/kltngfw/ngfw/internal/webinspection/gate"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// WebRuntimeAcceptance is an engine-local immutable readback from activation
// and heartbeat validation. It is NOT a wire DTO and is never accepted from
// Squid/ICAP as a claim of readiness. The callback must be a bounded in-memory
// snapshot read: Confirm invokes it while serializing against release barriers.
// Production installation remains owned by the web activation/supervisor seam.
type WebRuntimeAcceptance struct {
	Peers                           []bridge.RuntimeBinding
	Scope                           flow.Scope
	NamespaceInode                  uint64
	HTTPListener, HTTPSListener     netip.AddrPort
	HTTPReady, TLSReady             bool
	BundleID, BundleDigest          string
	ProfileRules                    map[string]string // compiled profile digest -> loaded rules digest
	ValidUntil                      time.Time         // engine receipt time + heartbeat TTL, never peer clock
	preparationID, descriptorDigest string            // set only by the local runtime registry
}

type webConnectionIdentity struct {
	Runtime bridge.RuntimeBinding
	Ticket  string
}

// WebEvaluation is metadata only. CompleteRaw means the coordinator has held
// the complete, replayable entity under its lease; it is separate from native
// coverage. The authenticated daemon adapter, never an HTTP client, sets it.
type WebEvaluation = webgate.Evaluation

func (s *GateService) acceptedWeb(in bridge.RuntimeBinding) (WebRuntimeAcceptance, error) {
	if s == nil || s.Runtime == nil || s.Runtime.Store == nil || s.WebAcceptance == nil && s.WebRuntimes == nil || s.WebReleases == nil || in.Validate() != nil {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	var a WebRuntimeAcceptance
	var err error
	if s.WebRuntimes != nil {
		a, err = s.WebRuntimes.Acceptance()
	} else {
		a, err = s.WebAcceptance()
	}
	now := time.Now()
	if err != nil || !now.Before(a.ValidUntil) || a.ValidUntil.Sub(now) > 10*time.Second || a.Scope != s.Scope || a.NamespaceInode == 0 || !validWebHash(a.BundleDigest) || len(a.ProfileRules) == 0 || len(a.ProfileRules) > 16 || len(a.Peers) == 0 || len(a.Peers) > 64 {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	found := false
	for _, p := range a.Peers {
		if p == in {
			found = true
		}
	}
	if !found || s.checkProxyRuntime(in.EngineInstanceID, uint64(in.Generation)) != nil {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	if s.WebRuntimes != nil && !s.webKernelMatches(in, a) {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	return a, nil
}

func (s *GateService) webConfig(in bridge.RuntimeBinding) (WebRuntimeAcceptance, domain.Config, error) {
	a, err := s.acceptedWeb(in)
	if err != nil || s.RunningConfig == nil {
		return a, domain.Config{}, domain.ErrWebUnavailable
	}
	c, g := s.RunningConfig()
	if g != uint64(in.Generation) || !domain.UsesWebInspection(c) || c.RequestGate.WebInspection == nil || a.BundleID != c.RequestGate.WebInspection.BundleID {
		return a, domain.Config{}, domain.ErrWebUnavailable
	}
	return a, c, nil
}

func (s *GateService) OpenWebConnection(ctx context.Context, in bridge.ConnectionOpen) (bridge.ConnectionGrant, error) {
	if ctx == nil || ctx.Err() != nil || in.Validate() != nil {
		return bridge.ConnectionGrant{}, bridge.ErrProtocol
	}
	a, c, err := s.webConfig(in.Runtime)
	if err != nil {
		return bridge.ConnectionGrant{}, err
	}
	listener := a.HTTPListener
	ready := a.HTTPReady
	if *in.IsTLS {
		listener = a.HTTPSListener
		ready = a.TLSReady
	}
	if !ready || !listener.IsValid() || listener != netip.AddrPortFrom(netip.MustParseAddr(in.LocalIP), in.LocalPort) || uint64(in.NamespaceInode) != a.NamespaceInode || in.ConntrackZone != a.Scope.ConntrackZone {
		return bridge.ConnectionGrant{}, bridge.ErrProtocol
	}
	s.gateMu.Lock()
	prior := s.gateConnections[in.ConnectionID]
	conflict := prior.web != nil && (prior.web.Runtime != in.Runtime || prior.open.TLS.SNI != in.SNI)
	s.gateMu.Unlock()
	if conflict {
		return bridge.ConnectionGrant{}, bridge.ErrProtocol
	}
	open := domain.ProxyConnectionOpen{EngineInstanceID: in.Runtime.EngineInstanceID, ConfigGeneration: uint64(in.Runtime.Generation), ConnectionID: in.ConnectionID, SourceIP: in.SourceIP, SourcePort: int(in.SourcePort), OriginalIP: in.OriginalIP, OriginalPort: int(in.OriginalPort), Protocol: "tcp", IsTLS: in.IsTLS, TLS: domain.TLSContext{SNI: in.SNI}}
	fresh, err := s.OpenConnection(ctx, open)
	if err != nil {
		return bridge.ConnectionGrant{}, err
	}
	if fresh.ConfigGeneration != uint64(in.Runtime.Generation) {
		return bridge.ConnectionGrant{}, domain.ErrWebUnavailable
	}
	ticket, err := webID()
	if err != nil {
		return bridge.ConnectionGrant{}, err
	}
	action := string(fresh.Action)
	if fresh.Action == domain.TLSGateInspectHTTP {
		action = "PLAIN_HTTP"
	}
	out := bridge.ConnectionGrant{DecisionID: fresh.DecisionID, Decision: bridge.ConnectionDecision{Runtime: in.Runtime, ConnectionID: in.ConnectionID, ConnectionTicket: ticket, Action: action, UpstreamIP: fresh.UpstreamIP, UpstreamPort: uint16(fresh.UpstreamPort), ExpiresInMS: 2000}}
	if fresh.Action == domain.TLSGateBlock {
		return out, nil
	}
	plan, ok := s.Runtime.CurrentProgram().CompiledRequestGateForPolicy(fresh.PolicyID)
	if !ok || plan.Generation != fresh.ConfigGeneration || plan.Backend != domain.WebBackendSquid || plan.WebBundleID != a.BundleID || !validWebHash(plan.WebProfileDigest) || !validWebHash(a.ProfileRules[plan.WebProfileDigest]) {
		return bridge.ConnectionGrant{}, domain.ErrWebUnavailable
	}
	if fresh.Action != domain.TLSGateInspectHTTP && fresh.Action != domain.TLSGateDecrypt {
		if !*in.IsTLS || (fresh.Action != domain.TLSGateBypass && fresh.Action != domain.TLSGateMetadataOnly) {
			return bridge.ConnectionGrant{}, bridge.ErrProtocol
		}
		// A splice has no request lease. Recheck the runtime after policy
		// evaluation and leave connection lifetime to the broker and M2.
		if _, err := s.acceptedWeb(in.Runtime); err != nil {
			return bridge.ConnectionGrant{}, err
		}
		return out, nil
	}
	g := domain.EffectiveRequestGateConfig(c)
	out.ProfileDigest, out.RulesDigest = plan.WebProfileDigest, a.ProfileRules[plan.WebProfileDigest]
	out.Limits = body.Limits{HeaderBytes: g.MaxHeaderBytes, RawBytes: g.MaxRawBodyBytes, DecodedBytes: g.MaxDecompressedBodyBytes, MaxRatio: g.MaxDecompressionRatio}
	out.RequestTimeout = time.Duration(c.RequestGate.WebInspection.BodyReadTimeoutMS+c.RequestGate.WebInspection.NativeTimeoutMS+c.RequestGate.WebInspection.ReleaseTimeoutMS) * time.Millisecond
	if out.RequestTimeout > 60*time.Second {
		return bridge.ConnectionGrant{}, domain.ErrWebUnavailable
	}
	s.gateMu.Lock()
	record, exists := s.gateConnections[in.ConnectionID]
	if !exists || !sameGateConnection(record.open, open) || record.web != nil && record.web.Runtime != in.Runtime {
		s.gateMu.Unlock()
		return bridge.ConnectionGrant{}, bridge.ErrProtocol
	}
	if record.web == nil {
		record.web = &webConnectionIdentity{Runtime: in.Runtime, Ticket: ticket}
		s.gateConnections[in.ConnectionID] = record
	} else {
		out.Decision.ConnectionTicket = record.web.Ticket
	}
	s.gateMu.Unlock()
	if _, err = s.acceptedWeb(in.Runtime); err != nil {
		return bridge.ConnectionGrant{}, err
	}
	return out, nil
}

func (s *GateService) webConnection(id string, runtime bridge.RuntimeBinding) (gateConnectionRecord, bool) {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	v, ok := s.gateConnections[id]
	return v, ok && time.Now().Before(v.expires) && v.web != nil && v.web.Runtime == runtime
}

func validateWebEvaluation(in WebEvaluation, a WebRuntimeAcceptance) error {
	if in.Validate() != nil {
		return waf.ErrEvidence
	}
	b, r := in.Binding, in.Context
	if !domain.ValidGateInstanceID(in.LeaseID) || !in.CompleteRaw || in.RemainingMS == 0 || in.RemainingMS > 60000 || b.RuntimeEpoch != in.Runtime.RuntimeEpoch || b.WorkerEpoch != in.Runtime.WorkerEpoch || b.Generation != in.Runtime.Generation || b.RequestID != r.RequestID || b.ConnectionID != r.ConnectionID || !validWebHash(b.RawDigest) || !validWebHash(b.ProfileDigest) || !validWebHash(b.RulesDigest) || a.ProfileRules[b.ProfileDigest] != b.RulesDigest || b.InspectionDigest != "" && !validWebHash(b.InspectionDigest) {
		return waf.ErrEvidence
	}
	// Reuse bounded v1 request metadata validation; no URI/query/header/body
	// content crosses this boundary. WAF evidence is validated separately.
	meta := domain.RequestInspectionResult{RequestID: r.RequestID, Coverage: domain.RequestCoverageUnavailable}
	if !validGateRequest(r, meta) || r.Truncated || r.HTTPVersion != "HTTP/1.1" || strings.ContainsAny(r.Path, "?#\r\n\x00") || strings.ContainsAny(r.Host, "\r\n\x00") || r.StreamID != nil {
		return waf.ErrEvidence
	}
	if in.Result != nil {
		if in.Failure != "NONE" || in.Result.Validate(b) != nil {
			return waf.ErrEvidence
		}
	} else if in.Failure == "NONE" {
		return waf.ErrEvidence
	}
	return nil
}

func (s *GateService) EvaluateWebRequest(ctx context.Context, in WebEvaluation) (icap.Decision, error) {
	if ctx == nil || ctx.Err() != nil {
		return icap.Decision{}, bridge.ErrProtocol
	}
	a, c, err := s.webConfig(in.Runtime)
	if err != nil {
		return icap.Decision{}, err
	}
	if err = validateWebEvaluation(in, a); err != nil {
		return icap.Decision{}, err
	}
	encoded, err := json.Marshal(in)
	if err != nil {
		return icap.Decision{}, waf.ErrEvidence
	}
	sum := sha256.Sum256(encoded)
	fingerprint := hex.EncodeToString(sum[:])
	if prior, exists, lookupErr := s.WebReleases.LookupEvaluation(in.Runtime, in.Binding.RequestID, fingerprint); exists || lookupErr != nil {
		if lookupErr != nil {
			return icap.Decision{}, lookupErr
		}
		return s.replayWebDecision(prior)
	}
	record, ok := s.webConnection(in.Context.ConnectionID, in.Runtime)
	if !ok {
		return icap.Decision{}, bridge.ErrProtocol
	}
	fresh, err := s.OpenConnection(ctx, record.open)
	if err != nil {
		return icap.Decision{}, err
	}
	id, err := webID()
	if err != nil {
		return icap.Decision{}, err
	}
	d := domain.RequestDecision{DecisionID: id, RequestID: in.Context.RequestID, SessionID: fresh.SessionID, PolicyID: fresh.PolicyID, ProfileID: fresh.ProfileID, ConfigGeneration: fresh.ConfigGeneration, Verdict: domain.RequestBlock, Coverage: domain.RequestCoverageUnavailable, HTTPStatus: 403, ReasonCode: "GATE_POLICY_NOT_ALLOWED"}
	plan, exists := s.Runtime.CurrentProgram().CompiledRequestGateForPolicy(fresh.PolicyID)
	profile := domain.WebProfile{}
	for _, p := range c.RequestGate.WebInspection.Profiles {
		if domain.WebProfileDigest(a.BundleID, p) == in.Binding.ProfileDigest {
			profile = p
			break
		}
	}
	if profile.ID == "" {
		return icap.Decision{}, waf.ErrEvidence
	}
	policyAllowed := (fresh.Action == domain.TLSGateInspectHTTP || fresh.Action == domain.TLSGateDecrypt) && (in.Context.SessionID == "" || in.Context.SessionID == fresh.SessionID) && ((in.Context.Scheme == "https") == *record.open.IsTLS)
	if policyAllowed {
		if !exists || plan.Generation != uint64(in.Runtime.Generation) || plan.WebProfileDigest != in.Binding.ProfileDigest || plan.WebBundleID != a.BundleID {
			return icap.Decision{}, waf.ErrEvidence
		}
		d, err = decideWebInspection(d, in.Result, in.Failure, profile.Mode, plan.FailMode)
		if err != nil {
			return icap.Decision{}, err
		}
	}
	g := domain.EffectiveRequestGateConfig(c)
	w := c.RequestGate.WebInspection
	if in.Context.BodyBytes > g.MaxRawBodyBytes || in.Context.DecodedBodyBytes > g.MaxDecompressedBodyBytes || in.Context.HeaderBytes > g.MaxHeaderBytes || in.RemainingMS > uint32(w.BodyReadTimeoutMS+w.NativeTimeoutMS+w.ReleaseTimeoutMS) {
		return icap.Decision{}, waf.ErrEvidence
	}
	if _, err = s.acceptedWeb(in.Runtime); err != nil || fresh.ConfigGeneration != uint64(in.Runtime.Generation) || ctx.Err() != nil {
		return icap.Decision{}, domain.ErrWebUnavailable
	}
	in.Context.SessionID = fresh.SessionID
	pending := ""
	if d.Verdict == domain.RequestAllow {
		pending, err = webID()
		if err != nil {
			return icap.Decision{}, err
		}
	}
	deadline := time.Now().Add(time.Duration(in.RemainingMS) * time.Millisecond)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	approved := bridge.ApprovedBinding{RequestID: in.Binding.RequestID, ConnectionID: in.Binding.ConnectionID, RuntimeEpoch: in.Binding.RuntimeEpoch, Generation: in.Binding.Generation, RawDigest: in.Binding.RawDigest, EntityBytes: bridge.Uint64(in.Context.BodyBytes)}
	if err = s.WebReleases.Register(WebPendingDecision{Runtime: in.Runtime, Binding: approved, LeaseID: in.LeaseID, DecisionID: id, PendingTicket: pending, EvaluationDigest: fingerprint, Allow: d.Verdict == domain.RequestAllow, Deadline: deadline}); err != nil {
		if prior, exists, lookupErr := s.WebReleases.LookupEvaluation(in.Runtime, in.Binding.RequestID, fingerprint); exists && lookupErr == nil {
			return s.replayWebDecision(prior)
		}
		return icap.Decision{}, err
	}
	inspection, web := webEvidence(in, a, profile.Mode)
	if !s.storeGateDecisionWithWeb(in.Context, inspection, d, web) {
		s.WebReleases.Cancel(in.Binding.RequestID, id)
		return icap.Decision{}, domain.ErrWebUnavailable
	}
	if policyAllowed && in.Result != nil && s.WebAudit != nil {
		s.WebAudit.publish(in.Result, d.Verdict)
	}
	return icap.Decision{Action: string(d.Verdict), DecisionID: id, PendingTicket: pending, RawDigest: in.Binding.RawDigest, EntityBytes: uint64(in.Context.BodyBytes), BlockStatus: d.HTTPStatus}, nil
}

func (s *GateService) replayWebDecision(prior WebPendingDecision) (icap.Decision, error) {
	_, d, ok := s.GetRequestDecision(prior.Binding.RequestID)
	if !ok || d.DecisionID != prior.DecisionID {
		return icap.Decision{}, ErrWebRelease
	}
	return icap.Decision{Action: string(d.Verdict), DecisionID: d.DecisionID, PendingTicket: prior.PendingTicket, RawDigest: prior.Binding.RawDigest, EntityBytes: uint64(prior.Binding.EntityBytes), BlockStatus: d.HTTPStatus}, nil
}

func webEvidence(in WebEvaluation, a WebRuntimeAcceptance, mode string) (domain.RequestInspectionResult, *domain.WebRequestEvidence) {
	inspection := domain.RequestInspectionResult{RequestID: in.Binding.RequestID, Coverage: domain.RequestCoverageUnavailable, ErrorCode: in.Failure, RulesetID: a.BundleID, RulesetHash: in.Binding.RulesDigest}
	w := &domain.WebRequestEvidence{Preview: in.Preview, Backend: domain.WebBackendSquid, RuntimeEpoch: in.Runtime.RuntimeEpoch, WorkerEpoch: in.Runtime.WorkerEpoch, BundleID: a.BundleID, BundleDigest: a.BundleDigest, ProfileDigest: in.Binding.ProfileDigest, RulesDigest: in.Binding.RulesDigest, RawDigest: in.Binding.RawDigest, InspectionDigest: in.Binding.InspectionDigest, Mode: mode, Scope: "REQUEST_ONLY", BodyComplete: in.CompleteRaw}
	if r := in.Result; r != nil {
		inspection.Coverage = domain.RequestCoverage(r.Coverage)
		inspection.Completed = r.Completed
		inspection.ErrorCode = ""
		if r.ProcessorError != "NONE" {
			inspection.ErrorCode = r.ProcessorError
		}
		inspection.DurationMS = int64(r.DurationMS)
		w.WouldBlock, w.ScoreSource, w.MatchesTruncated = r.WouldBlock, r.ScoreSource, r.TruncatedMatches
		if r.AnomalyScore != nil {
			v := *r.AnomalyScore
			w.AnomalyScore = &v
		}
		for _, p := range r.PhasesRun {
			w.PhasesRun = append(w.PhasesRun, uint16(p))
		}
		for _, m := range r.Matches {
			inspection.Alerts = append(inspection.Alerts, domain.RequestAlert{Detector: "modsecurity", SignatureID: m.RuleID, Category: "WAF", Message: m.MessageID, Action: "alert", Severity: m.Severity})
		}
	}
	return inspection, w
}

func (s *GateService) ConfirmWebRelease(ctx context.Context, in bridge.ReleaseClaim) (bridge.ReleasePermit, error) {
	if s == nil || s.WebReleases == nil {
		return bridge.ReleasePermit{}, domain.ErrWebUnavailable
	}
	return s.WebReleases.Confirm(ctx, in, func() error {
		if _, err := s.acceptedWeb(in.Runtime); err != nil {
			return err
		}
		request, decision, ok := s.GetRequestDecision(in.Binding.RequestID)
		if !ok || decision.DecisionID != in.DecisionID || decision.Verdict != domain.RequestAllow || request.ConnectionID != in.Binding.ConnectionID {
			return ErrWebRelease
		}
		connection, ok := s.webConnection(in.Binding.ConnectionID, in.Runtime)
		if !ok {
			return ErrWebRelease
		}
		client, upstream, err := validateGateOpen(connection.open)
		if err != nil {
			return err
		}
		program := s.Runtime.CurrentProgram()
		if program.Generation != uint64(in.Runtime.Generation) || s.Runtime.gateSourceBlocked(client.Addr()) {
			return ErrWebRelease
		}
		tuple := domain.Tuple{Family: domain.FamilyIPv4, SrcIP: client.Addr(), SrcPort: client.Port(), DstIP: upstream.Addr(), DstPort: upstream.Port(), Protocol: 6}
		src, dst := program.InferZones(tuple)
		if connection.sessionID != "" {
			v, exists := s.Runtime.Store.Get(connection.sessionID)
			if !exists || v.Revoked || v.State == domain.SessionClosed || v.EffectiveDecision == domain.DecisionDrop || v.EffectiveDecision == domain.DecisionReject || policyTupleForSession(v) != tuple {
				return ErrWebRelease
			}
			src, dst = v.SourceZone, v.DestinationZone
		} else {
			// The M2 event may arrive after evaluation but before first write.
			// Reuse its existing alias index; never query netlink or wait for a
			// resync while holding the release/barrier serialization lock.
			v, resolveErr := s.Runtime.Store.Resolve(flow.Key{Scope: s.Scope, Tuple: tuple})
			if resolveErr == nil {
				if v.Revoked || v.State == domain.SessionClosed || v.EffectiveDecision == domain.DecisionDrop || v.EffectiveDecision == domain.DecisionReject || policyTupleForSession(v) != tuple {
					return ErrWebRelease
				}
				src, dst = v.SourceZone, v.DestinationZone
			} else if !errors.Is(resolveErr, session.ErrSessionMissing) {
				return ErrWebRelease
			}
		}
		view := connectivity.ViewFromTuple(tuple, src, dst)
		match := program.Evaluate(view)
		plan := connectivity.SelectRequestGate(program, view)
		if match.Action != domain.DecisionAllow || match.PolicyID != decision.PolicyID || !plan.Enabled || plan.Backend != domain.WebBackendSquid || plan.Generation != uint64(in.Runtime.Generation) || plan.ProfileID != decision.ProfileID || s.Runtime.CurrentGeneration() != uint64(in.Runtime.Generation) {
			return ErrWebRelease
		}
		return nil
	})
}

func (s *GateService) ReportWebForward(ctx context.Context, in bridge.ForwardReport) (bridge.ResultReceipt, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.WebReleases == nil || s.Runtime == nil {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	// The ledger authenticates retained runtime/decision/permit identities even
	// after generation change. It cannot grant a new write from this report.
	ack, err := s.WebReleases.Report(in)
	if err != nil {
		return bridge.ResultReceipt{}, err
	}
	var event *domain.RuntimeEvent
	s.gateMu.Lock()
	defer func() {
		s.gateMu.Unlock()
		if event != nil {
			s.Runtime.publish(*event)
		}
	}()
	r, ok := s.gateDecisions[in.RequestID]
	if !ok || !time.Now().Before(r.expires) || r.evidence.Web == nil || r.evidence.Decision.DecisionID != in.DecisionID {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	e := r.evidence.Clone()
	if prior := e.Web.Forward; prior != nil && prior.Sequence >= uint64(in.Sequence) {
		return ack, nil
	}
	now := time.Now().UTC()
	e.Web.Forward = &domain.WebForwardEvidence{ReportID: in.ReportID, Sequence: uint64(in.Sequence), State: in.State, Failure: in.Failure, Terminal: in.Terminal, RequestBytesAttempted: uint64(in.RequestBytesAttempted), ResponseStatus: in.ResponseStatus, ResponseComplete: in.ResponseComplete, ObservedAt: now}
	e.Web = e.Web.Clone()
	if in.State == "RESPONSE_RECEIVED" {
		e.Forward = &domain.RequestForwardResult{HTTPStatus: int(*in.ResponseStatus), ReasonCode: "UPSTREAM_RESPONSE_RECEIVED", ObservedAt: now}
	}
	e.Sequence = s.gateSequence + 1
	encoded, err := json.Marshal(e)
	max := s.MaxEvidenceBytes
	if max <= 0 || max > 64<<20 {
		max = defaultEvidenceBytes
	}
	if err != nil || len(encoded) > max {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	for s.gateDecisionBytes-r.size+len(encoded) > max {
		id := s.gateEvictionCandidateLocked(in.RequestID)
		if id == "" {
			return bridge.ResultReceipt{}, ErrWebRelease
		}
		s.removeGateDecisionLocked(id, s.gateDecisions[id])
	}
	s.gateSequence++
	s.gateDecisionBytes += len(encoded) - r.size
	r.evidence, r.size = e, len(encoded)
	s.gateDecisions[in.RequestID] = r
	event = &domain.RuntimeEvent{Kind: domain.EventRequestGateResult, Class: domain.EventClassInspection, EventID: in.DecisionID, SessionID: e.Decision.SessionID, Timestamp: now, Generation: uint64(in.Runtime.Generation), Reason: "WEB_FORWARD_" + in.State}
	return ack, nil
}
