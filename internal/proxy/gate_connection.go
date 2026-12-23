package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/kltngfw/ngfw/internal/inspection/gatemetrics"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection"
)

var (
	ErrGateDecisionInvalid = errors.New("GATE_ENGINE_UNAVAILABLE")
	ErrGatePolicyBlocked   = errors.New("GATE_POLICY_NOT_ALLOWED")
	ErrGateHandlerMissing  = errors.New("GATE_REQUEST_HANDLER_UNAVAILABLE")
	ErrTLSHandshake        = errors.New("TLS_CLIENT_HANDSHAKE_FAILED")
	ErrUpstreamConnect     = errors.New("TLS_UPSTREAM_CONNECT_FAILED")
)

type ConnectionAuthorizer interface {
	OpenConnection(context.Context, domain.ProxyConnectionOpen) (domain.ProxyConnectionDecision, error)
}

type ConnectionAuthorizerFunc func(context.Context, domain.ProxyConnectionOpen) (domain.ProxyConnectionDecision, error)

func (f ConnectionAuthorizerFunc) OpenConnection(ctx context.Context, open domain.ProxyConnectionOpen) (domain.ProxyConnectionDecision, error) {
	return f(ctx, open)
}

// IPCConnectionAuthorizer forwards the connection context to ngfw-engine.
// It contains no local policy/profile evaluation.
type IPCConnectionAuthorizer struct {
	Client           *gateipc.Client
	EngineInstanceID string
	Generation       uint64
}

func (authorizer IPCConnectionAuthorizer) OpenConnection(ctx context.Context, open domain.ProxyConnectionOpen) (domain.ProxyConnectionDecision, error) {
	if authorizer.Client == nil {
		return domain.ProxyConnectionDecision{}, ErrGateDecisionInvalid
	}
	var decision domain.ProxyConnectionDecision
	open.EngineInstanceID, open.ConfigGeneration = authorizer.EngineInstanceID, authorizer.Generation
	meta, err := authorizer.Client.Call(ctx, gateipc.OpenConnection, open, &decision)
	if err != nil {
		return domain.ProxyConnectionDecision{}, err
	}
	if meta.DecisionID != decision.DecisionID || meta.ConfigGeneration != decision.ConfigGeneration {
		return domain.ProxyConnectionDecision{}, ErrGateDecisionInvalid
	}
	if authorizer.Generation != 0 && decision.ConfigGeneration != authorizer.Generation {
		return domain.ProxyConnectionDecision{}, ErrGateDecisionInvalid
	}
	return decision, nil
}

// HTTPConnectionGate will be supplied by the request-gate tasks. It must hold
// each request until the engine returns its final per-request verdict.
type HTTPConnectionGate interface {
	ServeHTTPConnection(context.Context, net.Conn, ConnectionContext, domain.ProxyConnectionDecision) error
}

type HTTPConnectionGateFunc func(context.Context, net.Conn, ConnectionContext, domain.ProxyConnectionDecision) error

func (f HTTPConnectionGateFunc) ServeHTTPConnection(ctx context.Context, connection net.Conn, value ConnectionContext, decision domain.ProxyConnectionDecision) error {
	return f(ctx, connection, value, decision)
}

type GateConnectionHandler struct {
	Authorizer          ConnectionAuthorizer
	HTTPGate            HTTPConnectionGate
	CA                  *inspection.MITMCA
	inboundTLS          map[domain.InboundTLSBinding]inboundTLSMaterial
	DialContext         func(context.Context, string, string) (net.Conn, error)
	ClientHelloBytes    int
	ClientHelloTimeout  time.Duration
	TLSHandshakeTimeout time.Duration
	clientHelloTimeout  atomic.Uint64
	clientHelloInvalid  atomic.Uint64
	tlsHandshakeFail    atomic.Uint64
	upstreamConnectFail atomic.Uint64
	bypassed            atomic.Uint64
	decrypted           atomic.Uint64
}

type GateConnectionStats struct {
	Counters map[string]uint64
}

func (handler *GateConnectionHandler) Stats() GateConnectionStats {
	if handler == nil {
		return GateConnectionStats{}
	}
	return GateConnectionStats{Counters: map[string]uint64{
		"bypassed": handler.bypassed.Load(), "decrypted": handler.decrypted.Load(),
		"client_hello_timeout":  handler.clientHelloTimeout.Load(),
		"client_hello_invalid":  handler.clientHelloInvalid.Load(),
		"tls_handshake_fail":    handler.tlsHandshakeFail.Load(),
		"upstream_connect_fail": handler.upstreamConnectFail.Load(),
	}}
}

func (handler *GateConnectionHandler) ServeProxyConnection(ctx context.Context, downstream net.Conn, value ConnectionContext) error {
	if handler == nil || handler.Authorizer == nil || downstream == nil || !value.ClientAddress.IsValid() || !value.OriginalDestination.IsValid() || value.ConnectionID == "" {
		return ErrGateDecisionInvalid
	}
	var buffered []byte
	var metadata domain.TLSContext
	var failureCode string
	if value.TLS {
		var err error
		metadata, buffered, err = PeekClientHello(ctx, downstream, handler.ClientHelloBytes, handler.ClientHelloTimeout)
		if err != nil {
			switch {
			case errors.Is(err, ErrClientHelloTimeout):
				handler.clientHelloTimeout.Add(1)
				failureCode = "TLS_CLIENTHELLO_TIMEOUT"
			case errors.Is(err, ErrClientHelloInvalid), errors.Is(err, inspection.ErrClientHelloIncomplete):
				handler.clientHelloInvalid.Add(1)
				failureCode = "TLS_CLIENTHELLO_INVALID"
			default:
				return err
			}
		}
	}
	isTLS := value.TLS
	open := domain.ProxyConnectionOpen{
		ConnectionID: value.ConnectionID,
		SourceIP:     value.ClientAddress.Addr().Unmap().String(), SourcePort: int(value.ClientAddress.Port()),
		OriginalIP: value.OriginalDestination.Addr().Unmap().String(), OriginalPort: int(value.OriginalDestination.Port()),
		Protocol: "tcp", IsTLS: &isTLS, TLS: metadata, TLSFailureCode: failureCode,
	}
	decision, err := handler.Authorizer.OpenConnection(ctx, open)
	if err != nil {
		return err
	}
	if err := validateConnectionDecision(value, decision); err != nil {
		return err
	}
	if failureCode != "" && decision.Action == domain.TLSGateDecrypt {
		return ErrGateDecisionInvalid
	}
	switch decision.Action {
	case domain.TLSGateBlock:
		return ErrGatePolicyBlocked
	case domain.TLSGateBypass, domain.TLSGateMetadataOnly:
		handler.bypassed.Add(1)
		return handler.rawTunnel(ctx, downstream, value.OriginalDestination, buffered)
	case domain.TLSGateInspectHTTP:
		if handler.HTTPGate == nil {
			return ErrGateHandlerMissing
		}
		return handler.HTTPGate.ServeHTTPConnection(ctx, downstream, value, decision)
	case domain.TLSGateDecrypt:
		if handler.HTTPGate == nil {
			return ErrGateHandlerMissing
		}
		return handler.serveDecrypted(ctx, downstream, value, decision, buffered)
	default:
		return ErrGateDecisionInvalid
	}
}

func validateConnectionDecision(value ConnectionContext, decision domain.ProxyConnectionDecision) error {
	if decision.DecisionID == "" || decision.ConfigGeneration == 0 || !decision.Action.Valid() || !decision.FailMode.Valid() || decision.UpstreamIP != value.OriginalDestination.Addr().Unmap().String() || decision.UpstreamPort != int(value.OriginalDestination.Port()) {
		return ErrGateDecisionInvalid
	}
	if value.TLS && decision.Action == domain.TLSGateInspectHTTP || !value.TLS && (decision.Action == domain.TLSGateMetadataOnly || decision.Action == domain.TLSGateDecrypt) {
		return ErrGateDecisionInvalid
	}
	if decision.InboundTLSBinding.Enabled() && (decision.Action != domain.TLSGateDecrypt || decision.FailMode != domain.GateFailClose) {
		return ErrGateDecisionInvalid
	}
	return nil
}

func (handler *GateConnectionHandler) rawTunnel(ctx context.Context, downstream net.Conn, target netip.AddrPort, buffered []byte) error {
	dial := handler.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	upstream, err := dial(ctx, "tcp", target.String())
	if err != nil {
		handler.upstreamConnectFail.Add(1)
		return fmt.Errorf("%w: %v", ErrUpstreamConnect, err)
	}
	defer upstream.Close()
	if len(buffered) > 0 {
		if _, err := io.Copy(upstream, bytes.NewReader(buffered)); err != nil {
			return err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = downstream.Close(); _ = upstream.Close() })
	defer stop()
	responseDone := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(downstream, upstream)
		closeWrite(downstream)
		closeRead(upstream)
		responseDone <- copyErr
	}()
	_, requestErr := io.Copy(upstream, downstream)
	closeWrite(upstream)
	closeRead(downstream)
	responseErr := <-responseDone
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if requestErr != nil && !errors.Is(requestErr, net.ErrClosed) {
		return requestErr
	}
	if responseErr != nil && !errors.Is(responseErr, net.ErrClosed) {
		return responseErr
	}
	return nil
}

func closeWrite(connection net.Conn) {
	if half, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}

func closeRead(connection net.Conn) {
	if half, ok := connection.(interface{ CloseRead() error }); ok {
		_ = half.CloseRead()
	}
}

type replayConn struct {
	net.Conn
	buffer *bytes.Reader
}

func (connection *replayConn) Read(target []byte) (int, error) {
	if connection.buffer.Len() > 0 {
		return connection.buffer.Read(target)
	}
	return connection.Conn.Read(target)
}

func (handler *GateConnectionHandler) serveDecrypted(ctx context.Context, downstream net.Conn, value ConnectionContext, decision domain.ProxyConnectionDecision, buffered []byte) error {
	wrapped := &replayConn{Conn: downstream, buffer: bytes.NewReader(buffered)}
	protocols := []string{"h2", "http/1.1"}
	var tlsConfig *tls.Config
	if binding := decision.InboundTLSBinding; binding.Enabled() {
		material, ok := handler.inboundTLS[binding]
		if !ok {
			return errInboundCertificate
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: protocols, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !matchesInboundHost(hello.ServerName, binding.InboundServerName) ||
				!usableInboundLeaf(material.certificate.Leaf, binding.InboundServerName, time.Now()) {
				return nil, errInboundCertificate
			}
			return &material.certificate, nil
		}}
	} else {
		if handler.CA == nil {
			return ErrGateHandlerMissing
		}
		tlsConfig = handler.CA.TLSConfig(protocols)
	}
	secure := tls.Server(wrapped, tlsConfig)
	defer secure.Close()
	timeout := handler.TLSHandshakeTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 5 * time.Second
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	handshakeStarted := gatemetrics.Start()
	handshakeErr := secure.HandshakeContext(handshakeCtx)
	gatemetrics.Finish(gatemetrics.TLSDownstream, handshakeStarted)
	if err := handshakeErr; err != nil {
		handler.tlsHandshakeFail.Add(1)
		return fmt.Errorf("%w: %v", ErrTLSHandshake, err)
	}
	handler.decrypted.Add(1)
	return handler.HTTPGate.ServeHTTPConnection(ctx, secure, value, decision)
}
