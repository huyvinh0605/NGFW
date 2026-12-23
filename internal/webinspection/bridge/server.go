package bridge

import (
	"context"
	"net"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

type Result struct {
	DecisionID string
	Payload    any
}

type Handler interface {
	HandleBridge(context.Context, Operation, any) (Result, error)
}

// Authorizer checks kernel peer credentials plus the supervisor's registered
// process incarnation before reading any frame. No role/UID comes from JSON.
type Authorizer func(*net.UnixConn) (RuntimeBinding, error)

type Server struct {
	Handler          Handler
	Authorize        Authorizer
	Workers, Pending int
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if s == nil || s.Handler == nil || s.Authorize == nil {
		return ErrProtocol
	}
	return gateipc.ServeBoundedUnix(ctx, listener, s.Workers, s.Pending, 2*time.Second, s.serveConn)
}

func requestRuntime(value any) (RuntimeBinding, error) {
	switch v := value.(type) {
	case ConnectionOpen:
		return v.Runtime, nil
	case RequestBegin:
		return v.Runtime, nil
	case ReleaseClaim:
		return v.Runtime, nil
	case ForwardReport:
		return v.Runtime, nil
	case LeaseRelease:
		return v.Runtime, nil
	case ConnectionClose:
		return v.Runtime, nil
	default:
		return RuntimeBinding{}, ErrProtocol
	}
}

func validResult(operation Operation, result Result, runtime RuntimeBinding) bool {
	noDecision := operation == BeginRequest || operation == ReleaseLease || operation == CloseConnection
	if !noDecision && !domain.ValidGateInstanceID(result.DecisionID) || noDecision && result.DecisionID != "" {
		return false
	}
	switch p := result.Payload.(type) {
	case ConnectionDecision:
		return operation == OpenConnection && p.Runtime == runtime && domain.ValidGateInstanceID(p.ConnectionID) && domain.ValidGateInstanceID(p.ConnectionTicket) && ipv4(p.UpstreamIP) && p.UpstreamPort > 0 && p.ExpiresInMS > 0 && p.ExpiresInMS <= 2000 && (p.Action == "BLOCK" || p.Action == "DECRYPT" || p.Action == "BYPASS" || p.Action == "METADATA_ONLY" || p.Action == "PLAIN_HTTP")
	case RequestLease:
		return operation == BeginRequest && p.Runtime == runtime && domain.ValidGateInstanceID(p.ConnectionID) && domain.ValidGateInstanceID(p.RequestID) && domain.ValidGateInstanceID(p.LeaseID) && domain.ValidGateInstanceID(p.ICAPTicket) && p.RequestOrdinal > 0 && p.HeldCapacityBytes <= 1048576 && p.RequestTimeoutMS > 0 && p.RequestTimeoutMS <= 60000
	case ReleasePermit:
		b := p.Binding
		return operation == AuthorizeWrite && p.Runtime == runtime && domain.ValidGateInstanceID(p.PermitID) && domain.ValidGateInstanceID(b.RequestID) && domain.ValidGateInstanceID(b.ConnectionID) && b.RuntimeEpoch == runtime.RuntimeEpoch && b.Generation == runtime.Generation && digest(b.RawDigest) && b.EntityBytes <= 1048576 && p.ExpiresInMS > 0 && p.ExpiresInMS <= 2000
	case ResultReceipt:
		return operation == ForwardResult && p.Runtime == runtime && domain.ValidGateInstanceID(p.RequestID) && domain.ValidGateInstanceID(p.ReportID) && p.Sequence > 0 && p.Accepted
	case LeaseReceipt:
		return operation == ReleaseLease && p.Runtime == runtime && domain.ValidGateInstanceID(p.ConnectionID) && domain.ValidGateInstanceID(p.RequestID) && domain.ValidGateInstanceID(p.LeaseID) && p.Accepted
	case CloseReceipt:
		return operation == CloseConnection && p.Runtime == runtime && domain.ValidGateInstanceID(p.ConnectionID) && p.Accepted
	default:
		return false
	}
}

func (s *Server) serveConn(parent context.Context, conn net.Conn) {
	defer conn.Close()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	runtime, err := s.Authorize(unix)
	if err != nil || runtime.Validate() != nil || ctx.Err() != nil {
		return
	}
	raw, err := gateipc.ReadWebFrame(conn)
	if err != nil {
		return
	}
	request, err := DecodeRequest(raw)
	if err != nil {
		return
	}
	response := Response{Version: gateipc.WebProtocolVersion, CorrelationID: request.CorrelationID, Operation: request.Operation, Code: "WEB_BRIDGE_REJECTED", Generation: runtime.Generation, Payload: struct{}{}}
	decoded, err := DecodePayload(request)
	if err == nil {
		var incoming RuntimeBinding
		incoming, err = requestRuntime(decoded)
		if err == nil && incoming != runtime {
			// Old-generation forward facts may update a retained decision. They
			// cannot authorize a new request/release; the engine checks the ledger.
			if (request.Operation == ForwardResult || request.Operation == ReleaseLease || request.Operation == CloseConnection) && incoming.EngineInstanceID == runtime.EngineInstanceID && incoming.RuntimeEpoch == runtime.RuntimeEpoch && incoming.WorkerEpoch == runtime.WorkerEpoch && incoming.Generation < runtime.Generation {
				runtime = incoming
			} else {
				err = ErrProtocol
			}
		}
	}
	if err == nil && ctx.Err() == nil {
		// Retained cleanup/evidence replies belong to the request generation,
		// not the currently advertised peer generation. They grant no new write.
		response.Generation = runtime.Generation
		result, callErr := s.Handler.HandleBridge(ctx, request.Operation, decoded)
		if callErr == nil && ctx.Err() == nil && validResult(request.Operation, result, runtime) {
			response.OK = true
			response.Code = "OK"
			response.DecisionID = result.DecisionID
			response.Payload = result.Payload
		}
	}
	// Do not serialize raw handler/OS errors or authorize using a stale response.
	if ctx.Err() == nil {
		_ = gateipc.WriteWebFrame(conn, response)
	}
}
