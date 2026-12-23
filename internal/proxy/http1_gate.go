package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/gatemetrics"
	"github.com/kltngfw/ngfw/internal/inspection/internalchannel"
	"github.com/kltngfw/ngfw/internal/inspection/requestworker"
	"golang.org/x/net/http2"
)

// RequestInspector returns evidence, never an ALLOW/BLOCK verdict.
type RequestInspector interface {
	InspectRequest(context.Context, string, inspection.GateHTTPRequest) (domain.RequestInspectionResult, error)
}

type RequestInspectorFunc func(context.Context, string, inspection.GateHTTPRequest) (domain.RequestInspectionResult, error)

func (f RequestInspectorFunc) InspectRequest(ctx context.Context, id string, request inspection.GateHTTPRequest) (domain.RequestInspectionResult, error) {
	return f(ctx, id, request)
}

// SuricataRequestInspector is the production adapter from a bounded worker
// pool to normalized, job-correlated evidence. It owns no policy decision.
type SuricataRequestInspector struct {
	Pool        *requestworker.Pool
	RulesetID   string
	RulesetHash string
}

func (inspector SuricataRequestInspector) InspectRequest(ctx context.Context, id string, request inspection.GateHTTPRequest) (domain.RequestInspectionResult, error) {
	if inspector.Pool == nil {
		return domain.RequestInspectionResult{}, requestworker.ErrUnavailable
	}
	job, err := inspector.Pool.Inspect(ctx, id, request)
	if err != nil {
		return domain.RequestInspectionResult{}, err
	}
	if job.Inspection != nil {
		return *job.Inspection, nil
	}
	return requestworker.NormalizeEVE(job, inspector.RulesetID, inspector.RulesetHash), nil
}

type RequestAuthorizer interface {
	EvaluateRequest(context.Context, domain.ProxyRequestEvaluation, uint64) (domain.RequestDecision, error)
}

type RequestAuthorizerFunc func(context.Context, domain.ProxyRequestEvaluation, uint64) (domain.RequestDecision, error)

func (f RequestAuthorizerFunc) EvaluateRequest(ctx context.Context, evaluation domain.ProxyRequestEvaluation, generation uint64) (domain.RequestDecision, error) {
	return f(ctx, evaluation, generation)
}

// IPCRequestAuthorizer validates the authoritative engine response. A proxy
// cannot turn a missing, stale or malformed engine reply into an ALLOW.
type IPCRequestAuthorizer struct {
	Client           *gateipc.Client
	EngineInstanceID string
	Generation       uint64
}

func (authorizer IPCRequestAuthorizer) EvaluateRequest(ctx context.Context, evaluation domain.ProxyRequestEvaluation, generation uint64) (domain.RequestDecision, error) {
	if authorizer.Client == nil {
		return domain.RequestDecision{}, ErrGateDecisionInvalid
	}
	var decision domain.RequestDecision
	if authorizer.Generation != 0 && generation != authorizer.Generation {
		return domain.RequestDecision{}, ErrGateDecisionInvalid
	}
	evaluation.EngineInstanceID, evaluation.ConfigGeneration = authorizer.EngineInstanceID, authorizer.Generation
	meta, err := authorizer.Client.CallAtGeneration(ctx, gateipc.EvaluateRequest, evaluation, &decision, generation)
	if err != nil {
		return domain.RequestDecision{}, err
	}
	if meta.DecisionID != decision.DecisionID || meta.ConfigGeneration != decision.ConfigGeneration || !validRequestDecision(evaluation.Context, decision, generation) {
		return domain.RequestDecision{}, ErrGateDecisionInvalid
	}
	if authorizer.Generation != 0 && decision.ConfigGeneration != authorizer.Generation {
		return domain.RequestDecision{}, ErrGateDecisionInvalid
	}
	return decision, nil
}

func validRequestDecision(request domain.RequestContext, decision domain.RequestDecision, minimumGeneration uint64) bool {
	if decision.DecisionID == "" || decision.RequestID != request.RequestID || decision.ConfigGeneration < minimumGeneration || !decision.Coverage.Valid() || decision.ReasonCode == "" {
		return false
	}
	switch decision.Verdict {
	case domain.RequestAllow:
		return decision.HTTPStatus == 0
	case domain.RequestBlock:
		return decision.HTTPStatus == http.StatusForbidden || decision.HTTPStatus == http.StatusRequestEntityTooLarge || decision.HTTPStatus == http.StatusServiceUnavailable || decision.HTTPStatus == http.StatusBadRequest
	default:
		return false
	}
}

// HTTP1RequestGate keeps a single downstream HTTP/1.1 connection in the Go
// server parser. One bounded inspection and engine verdict gates each request.
// TLS HTTP/1.1 uses verified upstream TLS. HTTP/2 streams reuse only the
// connection-scoped identity allocator; each request has its own gate state.
type HTTP1RequestGate struct {
	inboundTLS               map[domain.InboundTLSBinding]inboundTLSMaterial
	Limits                   domain.RequestGateConfig
	Inspector                RequestInspector
	Authorizer               RequestAuthorizer
	ResultReporter           RequestResultReporter
	DialContext              func(context.Context, string, string) (net.Conn, error)
	Roots                    *x509.CertPool
	counters                 requestGateCounters
	requestSlots             chan struct{}
	clientRequests           map[netip.Addr]int
	clientHeldBytes          map[netip.Addr]int
	heldBytes, peakHeldBytes int
	mu                       sync.Mutex
}

func (gate *HTTP1RequestGate) acquire(client netip.Addr) bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	client = client.Unmap()
	if !client.IsValid() {
		return false
	}
	limits := gate.Limits.WithDefaults()
	if gate.requestSlots == nil {
		gate.requestSlots = make(chan struct{}, limits.MaxConcurrentRequests)
		gate.clientRequests = make(map[netip.Addr]int)
	}
	if gate.clientRequests[client] >= limits.MaxPerClientRequests {
		return false
	}
	select {
	case gate.requestSlots <- struct{}{}:
		gate.clientRequests[client]++
		return true
	default:
		return false
	}
}

func (gate *HTTP1RequestGate) release(client netip.Addr) {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	client = client.Unmap()
	<-gate.requestSlots
	gate.clientRequests[client]--
	if gate.clientRequests[client] == 0 {
		delete(gate.clientRequests, client)
	}
}

func (gate *HTTP1RequestGate) ServeHTTPConnection(ctx context.Context, downstream net.Conn, value ConnectionContext, connectionDecision domain.ProxyConnectionDecision) error {
	if gate == nil || ctx == nil || downstream == nil || gate.Authorizer == nil || !value.OriginalDestination.IsValid() || connectionDecision.ConfigGeneration == 0 || connectionDecision.UpstreamIP != value.OriginalDestination.Addr().Unmap().String() || connectionDecision.UpstreamPort != int(value.OriginalDestination.Port()) {
		return ErrGateHandlerMissing
	}
	if value.TLS {
		secure, ok := downstream.(*tls.Conn)
		if !ok || !secure.ConnectionState().HandshakeComplete || connectionDecision.Action != domain.TLSGateDecrypt {
			return ErrGateHandlerMissing
		}
		protocol := secure.ConnectionState().NegotiatedProtocol
		if protocol != "" && protocol != "http/1.1" && protocol != "h2" {
			return ErrGateHandlerMissing
		}
	} else if connectionDecision.Action != domain.TLSGateInspectHTTP {
		return ErrGateHandlerMissing
	}
	limits := gate.Limits.WithDefaults()
	if limits.MaxConcurrentRequests < 1 || limits.MaxConcurrentRequests > 1024 || limits.MaxHTTP2Streams < 1 || limits.MaxHTTP2Streams > 256 || limits.MaxPerClientRequests < 1 || limits.MaxPerClientRequests > 1024 || limits.MaxHeaderBytes < 1 || limits.MaxHeaderBytes > 64<<10 || limits.MaxRawBodyBytes < 1 || limits.MaxRawBodyBytes > 1<<20 || limits.RequestTimeoutMillis < 100 || limits.RequestTimeoutMillis > 30000 {
		return inspection.ErrGateHTTPMalformed
	}
	allocator, err := NewRequestIdentityAllocator(value.ConnectionID)
	if err != nil {
		return err
	}
	upstreamHTTP2 := value.TLS && downstream.(*tls.Conn).ConnectionState().NegotiatedProtocol == "h2"
	// This transport belongs to exactly one downstream connection. Its dial
	// target and TLS identity cannot be changed by a later request's Host header.
	roots := gate.Roots
	if binding := connectionDecision.InboundTLSBinding; binding.Enabled() {
		material, ok := gate.inboundTLS[binding]
		if !ok {
			return errInboundCertificate
		}
		roots = material.roots
	}
	transport, err := gate.newUpstreamTransport(value.OriginalDestination, value.TLS, upstreamHTTP2, connectionDecision.UpstreamHost, roots)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	server := &http.Server{
		MaxHeaderBytes:    limits.MaxHeaderBytes,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       3 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			gate.handleRequest(w, request, downstream, value, connectionDecision, allocator, limits, transport)
		}),
	}
	if upstreamHTTP2 {
		stop := context.AfterFunc(ctx, func() { _ = downstream.Close() })
		defer stop()
		streams := min(limits.MaxHTTP2Streams, limits.MaxPerClientRequests)
		h2 := &http2.Server{
			MaxConcurrentStreams: uint32(streams), MaxDecoderHeaderTableSize: 4096,
			MaxEncoderHeaderTableSize: 4096, MaxReadFrameSize: 16 << 10,
			MaxUploadBufferPerConnection: 256 << 10, MaxUploadBufferPerStream: 64 << 10,
			IdleTimeout: 3 * time.Minute,
		}
		h2.ServeConn(downstream, &http2.ServeConnOpts{Context: ctx, BaseConfig: server, Handler: server.Handler})
		return nil
	}
	listener := newOneConnectionListener(downstream)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close(); _ = downstream.Close() })
	defer stop()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

func (gate *HTTP1RequestGate) handleRequest(w http.ResponseWriter, request *http.Request, downstream net.Conn, connection ConnectionContext, connectionDecision domain.ProxyConnectionDecision, allocator *RequestIdentityAllocator, limits domain.RequestGateConfig, transport *gateUpstreamTransport) {
	heldStarted := gatemetrics.Start()
	heldRecorded := false
	defer func() {
		if !heldRecorded {
			gatemetrics.Finish(gatemetrics.HeldRequest, heldStarted)
		}
	}()
	admissionStarted := gatemetrics.Start()
	gate.counters.intercepted.Add(1)
	if binding := connectionDecision.InboundTLSBinding; binding.Enabled() && !matchesInboundHost(request.Host, binding.InboundServerName) {
		writeGateStatus(w, request, http.StatusMisdirectedRequest)
		return
	}
	if request.ProtoMajor != 1 && request.ProtoMajor != 2 || request.ProtoMajor == 1 && request.ProtoMinor != 1 || request.ProtoMajor == 2 && request.ProtoMinor != 0 || request.Method == http.MethodConnect || request.Header.Get("Upgrade") != "" {
		writeGateStatus(w, request, http.StatusBadRequest)
		return
	}
	if !gate.acquire(connection.ClientAddress.Addr()) {
		gate.counters.capacityRejected.Add(1)
		writeGateStatus(w, request, http.StatusServiceUnavailable)
		return
	}
	gatemetrics.Finish(gatemetrics.Admission, admissionStarted)
	defer gate.release(connection.ClientAddress.Addr())
	lease := gate.byteLease(connection.ClientAddress.Addr())
	defer lease.close()
	if !lease.reserve(2*limits.MaxHeaderBytes + limits.MaxHeaderCount*128 + 4096) {
		gate.counters.capacityRejected.Add(1)
		writeGateStatus(w, request, http.StatusServiceUnavailable)
		return
	}
	gate.counters.activeRequests.Add(1)
	defer gate.counters.activeRequests.Add(-1)
	requestCtx, cancel := context.WithTimeout(request.Context(), time.Duration(limits.RequestTimeoutMillis)*time.Millisecond)
	defer cancel()
	// HTTP/1.1 has one active body reader per connection. A network read
	// deadline makes a slow/truncated body release its bounded request slot.
	// HTTP/2 streams share the TCP connection, so the stream body is canceled
	// through its own context instead of setting a connection-wide deadline.
	if request.ProtoMajor == 1 {
		if err := downstream.SetReadDeadline(deadlineOf(requestCtx)); err != nil {
			writeGateStatus(w, request, http.StatusServiceUnavailable)
			return
		}
	}
	readStarted := gatemetrics.Start()
	body, err := readGateRequestBody(requestCtx, request.Body, limits.MaxRawBodyBytes, lease)
	gatemetrics.Finish(gatemetrics.ReadBody, readStarted)
	if request.ProtoMajor == 1 {
		_ = downstream.SetReadDeadline(time.Time{})
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrHeldBytesFull) {
			gate.counters.capacityRejected.Add(1)
			status = http.StatusServiceUnavailable
		}
		var networkError net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError) && networkError.Timeout() || !time.Now().Before(deadlineOf(requestCtx)) {
			gate.counters.inspectionTimeout.Add(1)
			status = http.StatusServiceUnavailable
		}
		writeGateStatus(w, request, status)
		return
	}
	defer body.Close()
	normalizeStarted := gatemetrics.Start()
	prefixBytes := min(len(body.buffered), limits.MaxRawBodyBytes)
	if !lease.reserve(2 * prefixBytes) {
		gate.counters.capacityRejected.Add(1)
		writeGateStatus(w, request, http.StatusServiceUnavailable)
		return
	}
	requestContext, normalized, err := allocator.NormalizeBufferedRequest(request, body, connectionDecision.SessionID, connection.TLS, limits)
	gatemetrics.Finish(gatemetrics.Normalize, normalizeStarted)
	lease.release(prefixBytes)
	if err != nil {
		writeGateStatus(w, request, gateParseStatus(err))
		return
	}
	if requestContext.Truncated && len(request.Trailer) != 0 {
		writeGateStatus(w, request, http.StatusBadRequest)
		return
	}
	evidence := domain.RequestInspectionResult{RequestID: requestContext.RequestID, Coverage: domain.RequestCoverageUnavailable, ErrorCode: "GATE_SENSOR_UNAVAILABLE", RulesetID: limits.RulesetID}
	if requestContext.Truncated {
		gate.counters.bodyLimit.Add(1)
		evidence.Coverage = domain.RequestCoveragePartial
		evidence.ErrorCode = "GATE_REQUEST_TOO_LARGE"
	} else {
		decodeCapacity := len(normalized.Body)
		if normalized.ContentEncoding == "gzip" || normalized.ContentEncoding == "deflate" {
			decodeCapacity = min(limits.MaxDecompressedBodyBytes, len(normalized.Body)*limits.MaxDecompressionRatio)
		}
		decodeReservation := 2 * decodeCapacity
		if normalized.ContentEncoding != "" && normalized.ContentEncoding != "identity" && normalized.ContentEncoding != "gzip" && normalized.ContentEncoding != "deflate" {
			decodeReservation = 0
		}
		if normalized.ContentEncoding == "gzip" || normalized.ContentEncoding == "deflate" {
			decodeReservation += 128 << 10
		}
		if !lease.reserve(decodeReservation) {
			gate.counters.capacityRejected.Add(1)
			writeGateStatus(w, request, http.StatusServiceUnavailable)
			return
		}
		decodeStarted := gatemetrics.Start()
		decoded, decodeErr := inspection.DecodeGateBody(requestCtx, normalized.ContentEncoding, normalized.Body, false, limits.MaxDecompressedBodyBytes, limits.MaxDecompressionRatio)
		gatemetrics.Finish(gatemetrics.Decode, decodeStarted)
		lease.release(decodeReservation - cap(decoded))
		if decodeErr != nil {
			evidence.ErrorCode = inspectionFailureCode(decodeErr)
			if errors.Is(decodeErr, inspection.ErrGateDecompressionLimit) {
				evidence.Coverage = domain.RequestCoveragePartial
			}
		} else {
			requestContext.DecodedBodyBytes = len(decoded)
			lease.release(len(normalized.Body))
			normalized.Body = decoded
			if gate.Inspector != nil {
				// Reserve the final quarter of the request deadline for the engine.
				remaining := time.Until(deadlineOf(requestCtx))
				inspectCtx, inspectCancel := context.WithTimeout(requestCtx, max(time.Millisecond, remaining*3/4))
				// Identity comes from the authorized connection and gate ordinal,
				// never from an HTTP header or the synthetic channel tuple.
				if bound, err := internalchannel.WithRequestIdentity(inspectCtx, internalchannel.RequestIdentity{
					ConnectionID: requestContext.ConnectionID, RequestOrdinal: requestContext.RequestOrdinal,
					PolicyID: connectionDecision.PolicyID, ConfigGeneration: connectionDecision.ConfigGeneration,
				}); err == nil {
					inspectCtx = bound
				}
				result, inspectErr := gate.Inspector.InspectRequest(inspectCtx, requestContext.RequestID, normalized)
				inspectCancel()
				if inspectErr != nil {
					evidence.ErrorCode = inspectionFailureCode(inspectErr)
				} else if result.RequestID == requestContext.RequestID && result.Coverage.Valid() {
					evidence = result
				}
			}
		}
	}
	switch evidence.ErrorCode {
	case "GATE_INSPECTION_TIMEOUT":
		gate.counters.inspectionTimeout.Add(1)
	case "GATE_QUEUE_FULL":
		gate.counters.queueRejected.Add(1)
	case "GATE_DECOMPRESSION_LIMIT":
		gate.counters.decompressionLimit.Add(1)
	}
	engineStarted := gatemetrics.Start()
	decision, err := gate.Authorizer.EvaluateRequest(requestCtx, domain.ProxyRequestEvaluation{Context: requestContext, Inspection: evidence}, connectionDecision.ConfigGeneration)
	gatemetrics.Finish(gatemetrics.Engine, engineStarted)
	gatemetrics.Finish(gatemetrics.HeldRequest, heldStarted)
	heldRecorded = true
	if err != nil || !validRequestDecision(requestContext, decision, connectionDecision.ConfigGeneration) {
		gate.counters.engineUnavailable.Add(1)
		writeGateStatus(w, request, http.StatusServiceUnavailable)
		return
	}
	if decision.Verdict != domain.RequestAllow {
		gate.counters.requestBlocked.Add(1)
		if decision.HTTPStatus == http.StatusServiceUnavailable || decision.HTTPStatus == http.StatusRequestEntityTooLarge {
			gate.counters.failClose.Add(1)
		}
		writeGateStatus(w, request, decision.HTTPStatus)
		return
	}
	gate.counters.requestAllowed.Add(1)
	if decision.Coverage != domain.CoverageComplete {
		gate.counters.failOpen.Add(1)
	}
	replay, err := body.ReplayAfterAllow(decision, requestContext.RequestID)
	if err != nil {
		writeGateStatus(w, request, http.StatusServiceUnavailable)
		return
	}
	defer replay.Close()
	gate.forwardAllowed(w, request, replay, connection.OriginalDestination, connection.TLS, transport, requestContext, decision)
}

func deadlineOf(ctx context.Context) time.Time {
	deadline, _ := ctx.Deadline()
	return deadline
}

func gateParseStatus(err error) int {
	switch {
	case errors.Is(err, inspection.ErrGateHeadersTooLarge):
		return http.StatusRequestHeaderFieldsTooLarge
	case errors.Is(err, inspection.ErrGateURLTooLong):
		return http.StatusRequestURITooLong
	case errors.Is(err, inspection.ErrGateBodyTooLarge):
		return http.StatusRequestEntityTooLarge
	default:
		return http.StatusBadRequest
	}
}

func inspectionFailureCode(err error) string {
	var evidenceError *requestworker.EvidenceError
	if errors.As(err, &evidenceError) {
		return evidenceError.Code
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "GATE_INSPECTION_TIMEOUT"
	case errors.Is(err, requestworker.ErrQueueFull):
		return "GATE_QUEUE_FULL"
	case errors.Is(err, inspection.ErrGateUnsupportedEncoding):
		return "GATE_UNSUPPORTED_ENCODING"
	case errors.Is(err, inspection.ErrGateDecompressionInvalid):
		return "GATE_REQUEST_MALFORMED"
	case errors.Is(err, inspection.ErrGateDecompressionLimit):
		return "GATE_DECOMPRESSION_LIMIT"
	default:
		return "GATE_SENSOR_UNAVAILABLE"
	}
}

func writeGateStatus(w http.ResponseWriter, request *http.Request, status int) {
	if request.ProtoMajor == 1 {
		request.Close = true // A denied/partial HTTP/1 body must not become the next request.
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

func (gate *HTTP1RequestGate) forwardAllowed(w http.ResponseWriter, inbound *http.Request, body io.ReadCloser, target netip.AddrPort, secure bool, transport *gateUpstreamTransport, requestContext domain.RequestContext, decision domain.RequestDecision) {
	result := domain.ProxyRequestResult{RequestID: requestContext.RequestID, ConnectionID: requestContext.ConnectionID,
		DecisionID: decision.DecisionID, ConfigGeneration: decision.ConfigGeneration,
		HTTPStatus: http.StatusBadGateway, ReasonCode: "UPSTREAM_RESPONSE_INVALID"}
	defer func() { gate.reportResult(inbound.Context(), result) }()
	scheme := "http"
	if secure {
		scheme = "https"
	}
	requestURL := &url.URL{Scheme: scheme, Host: target.String(), Path: inbound.URL.Path, RawPath: inbound.URL.RawPath, RawQuery: inbound.URL.RawQuery, ForceQuery: inbound.URL.ForceQuery}
	upstream, err := http.NewRequestWithContext(inbound.Context(), inbound.Method, requestURL.String(), body)
	if err != nil {
		result.HTTPStatus, result.ReasonCode = http.StatusBadRequest, "UPSTREAM_REQUEST_INVALID"
		writeGateStatus(w, inbound, http.StatusBadRequest)
		return
	}
	upstream.URL = requestURL
	upstream.Host = inbound.Host
	upstream.Header = inbound.Header.Clone()
	stripHopHeaders(upstream.Header)
	upstream.ContentLength = inbound.ContentLength
	upstream.Trailer = inbound.Trailer.Clone()
	// The bounded connection-scoped transport may reuse an upstream connection
	// after a fully consumed response. A BLOCK never calls this function.
	upstream.Close = false
	forwardCtx, cancel := context.WithTimeout(inbound.Context(), 30*time.Second)
	defer cancel()
	forwardStarted := gatemetrics.Start()
	defer gatemetrics.Finish(gatemetrics.Forward, forwardStarted)
	response, requested, err := transport.roundTrip(upstream.WithContext(forwardCtx))
	gatemetrics.Finish(gatemetrics.UpstreamFirstByte, forwardStarted)
	result.ClientCertificateRequested = requested
	if err != nil {
		result.ReasonCode = upstreamFailureCode(err, secure)
		switch {
		case errors.Is(err, ErrUpstreamMTLS):
			gate.counters.upstreamMTLSUnsupported.Add(1)
		case errors.Is(err, ErrUpstreamVerify):
			gate.counters.upstreamVerifyFail.Add(1)
		case errors.Is(err, ErrUpstreamHandshake):
			gate.counters.upstreamHandshakeFail.Add(1)
		default:
			gate.counters.upstreamConnectFail.Add(1)
		}
		writeGateStatus(w, inbound, http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusSwitchingProtocols {
		writeGateStatus(w, inbound, http.StatusBadGateway)
		return
	}
	responseHeaders := response.Header.Clone()
	stripHopHeaders(responseHeaders)
	for name, values := range responseHeaders {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	result.HTTPStatus = response.StatusCode
	result.ReasonCode = "UPSTREAM_RESPONSE_TRUNCATED"
	if _, err := io.Copy(w, response.Body); err != nil {
		// A truncated upstream response must not be reused as a valid keep-alive
		// response to another downstream request.
		panic(http.ErrAbortHandler)
	}
	result.ReasonCode = "UPSTREAM_RESPONSE_RECEIVED"
}

func (gate *HTTP1RequestGate) newUpstreamTransport(target netip.AddrPort, secure, http2Upstream bool, hostname string, roots *x509.CertPool) (*gateUpstreamTransport, error) {
	dial := gate.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	transport := &gateUpstreamTransport{secure: secure, Transport: &http.Transport{
		Proxy: nil, DialContext: dial,
		DisableCompression: true, ResponseHeaderTimeout: 10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10, MaxConnsPerHost: 8,
		MaxIdleConns: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 15 * time.Second,
	}}
	if secure {
		transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			protocols := []string{"http/1.1"}
			if http2Upstream {
				protocols = []string{"h2", "http/1.1"}
			}
			return dialTrackedUpstream(ctx, target, hostname, roots, dial, protocols, &transport.tlsStates)
		}
		if http2Upstream {
			h2, err := http2.ConfigureTransports(transport.Transport)
			if err != nil {
				return nil, err
			}
			h2.MaxHeaderListSize = 64 << 10
			h2.MaxReadFrameSize = 16 << 10
			h2.MaxDecoderHeaderTableSize = 4096
			h2.MaxEncoderHeaderTableSize = 4096
			h2.StrictMaxConcurrentStreams = true
			h2.IdleConnTimeout = 5 * time.Second
		}
	}
	return transport, nil
}

func stripHopHeaders(headers http.Header) {
	for _, item := range headers.Values("Connection") {
		for _, token := range strings.Split(item, ",") {
			headers.Del(strings.TrimSpace(token))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Expect"} {
		headers.Del(name)
	}
}

type oneConnectionListener struct {
	conn     net.Conn
	mu       sync.Mutex
	accepted bool
	done     chan struct{}
	once     sync.Once
}

func newOneConnectionListener(conn net.Conn) *oneConnectionListener {
	return &oneConnectionListener{conn: conn, done: make(chan struct{})}
}

func (listener *oneConnectionListener) Accept() (net.Conn, error) {
	listener.mu.Lock()
	if !listener.accepted {
		listener.accepted = true
		listener.mu.Unlock()
		return &observedConnection{Conn: listener.conn, done: listener.Close}, nil
	}
	listener.mu.Unlock()
	<-listener.done
	return nil, net.ErrClosed
}

func (listener *oneConnectionListener) Close() error {
	listener.once.Do(func() { close(listener.done) })
	return nil
}

func (listener *oneConnectionListener) Addr() net.Addr { return listener.conn.LocalAddr() }

type observedConnection struct {
	net.Conn
	done func() error
}

func (connection *observedConnection) Close() error {
	err := connection.Conn.Close()
	_ = connection.done()
	return err
}
