package gate

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
)

type Handler interface {
	OpenWebConnection(context.Context, bridge.ConnectionOpen) (bridge.ConnectionGrant, error)
	EvaluateWebRequest(context.Context, Evaluation) (icap.Decision, error)
	ConfirmWebRelease(context.Context, bridge.ReleaseClaim) (bridge.ReleasePermit, error)
	ReportWebForward(context.Context, bridge.ForwardReport) (bridge.ResultReceipt, error)
}

// Authorize must verify SO_PEERCRED AND registered process incarnation before
// any frame is read. Its bounded immutable list is the set of Squid identities
// this daemon may relay; no role or process identity is trusted from JSON.
type Authorizer func(*net.UnixConn) ([]bridge.RuntimeBinding, error)
type ControlHandler interface {
	AuthorizeWebSupervisor(*net.UnixConn) error
	SyncWebRuntime(context.Context, *net.UnixConn, control.Heartbeat) (control.Directive, error)
}
type Server struct {
	Handler          Handler
	Control          ControlHandler
	Authorize        Authorizer
	Workers, Pending int
}

func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	if s == nil || s.Handler == nil && s.Control == nil || s.Handler != nil && s.Authorize == nil {
		return ErrRejected
	}
	return gateipc.ServeBoundedUnix(ctx, l, s.Workers, s.Pending, 2*time.Second, s.serveConn)
}
func authorized(peers []bridge.RuntimeBinding, in bridge.RuntimeBinding, op Operation) bool {
	if len(peers) == 0 || len(peers) > 64 || in.Validate() != nil {
		return false
	}
	for _, p := range peers {
		if p.Validate() != nil {
			return false
		}
	}
	for _, p := range peers {
		if in == p {
			return true
		}
		if op == Forward && in.EngineInstanceID == p.EngineInstanceID && in.RuntimeEpoch == p.RuntimeEpoch && in.WorkerEpoch == p.WorkerEpoch && in.Generation < p.Generation {
			return true
		}
	}
	return false
}
func (s *Server) serveConn(parent context.Context, conn net.Conn) {
	defer conn.Close()
	u, ok := conn.(*net.UnixConn)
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
	var peers []bridge.RuntimeBinding
	if s.Handler != nil && s.Authorize != nil {
		var err error
		peers, err = s.Authorize(u)
		if err != nil || len(peers) > 64 {
			peers = nil
		}
	}
	controlAllowed := s.Control != nil && s.Control.AuthorizeWebSupervisor(u) == nil
	if len(peers) == 0 && !controlAllowed || ctx.Err() != nil {
		return
	}
	raw, err := gateipc.ReadWebFrame(conn)
	if err != nil {
		return
	}
	r, err := decodeRequest(raw)
	if err != nil {
		return
	}
	out := response{Version: 2, CorrelationID: r.CorrelationID, Operation: r.Operation, Code: "WEB_GATE_REJECTED", Payload: json.RawMessage(`{}`)}
	decoded, in, err := decodePayload(r.Operation, r.Payload)
	requestAllowed := r.Operation != SyncRuntime && s.Handler != nil && authorized(peers, in, r.Operation)
	if err == nil && (requestAllowed || r.Operation == SyncRuntime && controlAllowed) && ctx.Err() == nil {
		out.Generation = in.Generation
		var payload any
		var id string
		switch v := decoded.(type) {
		case control.Heartbeat:
			var d control.Directive
			d, err = s.Control.SyncWebRuntime(ctx, u, v)
			payload = d
			id = v.PreparationID
		case bridge.ConnectionOpen:
			var g bridge.ConnectionGrant
			g, err = s.Handler.OpenWebConnection(ctx, v)
			payload = encodeGrant(g)
			id = g.DecisionID
		case Evaluation:
			var d icap.Decision
			d, err = s.Handler.EvaluateWebRequest(ctx, v)
			payload = encodeDecision(d)
			id = d.DecisionID
		case bridge.ReleaseClaim:
			var p bridge.ReleasePermit
			p, err = s.Handler.ConfirmWebRelease(ctx, v)
			payload = p
			id = v.DecisionID
		case bridge.ForwardReport:
			var a bridge.ResultReceipt
			a, err = s.Handler.ReportWebForward(ctx, v)
			payload = a
			id = v.DecisionID
		default:
			err = ErrRejected
		}
		if err == nil && ctx.Err() == nil && domain.ValidGateInstanceID(id) {
			encoded, e := json.Marshal(payload)
			// Validate the exact bytes the client will consume, even for a faulty
			// handler. A zero/partial typed result must not become a successful RPC.
			if e == nil && validateReply(r.Operation, encoded, decoded) == nil {
				out.OK = true
				out.Code = "OK"
				out.DecisionID = id
				out.Payload = encoded
			}
		}
	}
	if ctx.Err() == nil {
		_ = gateipc.WriteWebFrame(conn, out)
	}
}

func decodePermit(raw []byte, in bridge.ReleaseClaim) (bridge.ReleasePermit, error) {
	var p bridge.ReleasePermit
	if gateipc.DecodeWebObject(raw, &p, "runtime", "binding", "permit_id", "expires_in_ms") != nil || p.Runtime != in.Runtime || p.Binding != in.Binding || !domain.ValidGateInstanceID(p.PermitID) || p.ExpiresInMS == 0 || p.ExpiresInMS > 2000 {
		return p, ErrRejected
	}
	return p, nil
}
func decodeReceipt(raw []byte, in bridge.ForwardReport) (bridge.ResultReceipt, error) {
	var a bridge.ResultReceipt
	if gateipc.DecodeWebObject(raw, &a, "runtime", "request_id", "report_id", "sequence", "accepted", "duplicate", "terminal") != nil || a.Runtime != in.Runtime || a.RequestID != in.RequestID || a.ReportID != in.ReportID || a.Sequence != in.Sequence || !a.Accepted || a.Terminal != in.Terminal {
		return a, ErrRejected
	}
	return a, nil
}
func validateReply(op Operation, raw []byte, in any) error {
	switch v := in.(type) {
	case control.Heartbeat:
		_, err := control.DecodeDirective(raw, v)
		return err
	case bridge.ConnectionOpen:
		_, e := decodeGrant(raw, v)
		return e
	case Evaluation:
		_, e := decodeDecision(raw, v)
		return e
	case bridge.ReleaseClaim:
		_, e := decodePermit(raw, v)
		return e
	case bridge.ForwardReport:
		_, e := decodeReceipt(raw, v)
		return e
	}
	return ErrRejected
}
