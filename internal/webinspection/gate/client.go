package gate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
)

// Client never retries an ambiguous exchange. In particular a lost response
// to Confirm must close that request, not issue a second upstream attempt.
type Client struct {
	socket    string
	runtime   bridge.RuntimeBinding
	authorize func(*net.UnixConn) error
	slots     chan struct{}
}

func NewClient(socket string, runtime bridge.RuntimeBinding, authorize func(*net.UnixConn) error, maxConcurrent int) (*Client, error) {
	if !filepath.IsAbs(socket) || runtime.Validate() != nil || authorize == nil || maxConcurrent < 1 || maxConcurrent > 128 {
		return nil, ErrRejected
	}
	return &Client{socket: socket, runtime: runtime, authorize: authorize, slots: make(chan struct{}, maxConcurrent)}, nil
}
func (c *Client) call(ctx context.Context, op Operation, input any) (response, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return response{}, ErrRejected
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		return response{}, ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	data, err := json.Marshal(input)
	if err != nil {
		return response{}, ErrRejected
	}
	_, binding, err := decodePayload(op, data)
	if err != nil || binding != c.runtime {
		return response{}, ErrRejected
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return response{}, ErrRejected
	}
	id := hex.EncodeToString(random[:])
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
	if err != nil {
		return response{}, ErrRejected
	}
	defer conn.Close()
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return response{}, ErrRejected
	}
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return response{}, ErrRejected
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if c.authorize(u) != nil || ctx.Err() != nil {
		return response{}, ErrRejected
	}
	if gateipc.WriteWebFrame(conn, request{2, id, op, data}) != nil {
		return response{}, ErrRejected
	}
	raw, err := gateipc.ReadWebFrame(conn)
	if err != nil {
		return response{}, ErrRejected
	}
	var out response
	if gateipc.DecodeWebObject(raw, &out, "version", "correlation_id", "operation", "ok", "code", "generation", "decision_id", "payload") != nil || ctx.Err() != nil || out.Version != 2 || out.CorrelationID != id || out.Operation != op || out.Generation != binding.Generation || !out.OK || out.Code != "OK" || !domain.ValidGateInstanceID(out.DecisionID) || validateReply(op, out.Payload, input) != nil {
		return response{}, ErrRejected
	}
	return out, nil
}
func (c *Client) OpenWebConnection(ctx context.Context, in bridge.ConnectionOpen) (bridge.ConnectionGrant, error) {
	out, err := c.call(ctx, Open, in)
	if err != nil {
		return bridge.ConnectionGrant{}, err
	}
	g, err := decodeGrant(out.Payload, in)
	if g.DecisionID != out.DecisionID {
		return bridge.ConnectionGrant{}, ErrRejected
	}
	return g, err
}

func (c *Client) SyncWebRuntime(ctx context.Context, h control.Heartbeat) (control.Directive, error) {
	out, err := c.call(ctx, SyncRuntime, h)
	if err != nil {
		return control.Directive{}, err
	}
	if out.DecisionID != h.PreparationID {
		return control.Directive{}, ErrRejected
	}
	return control.DecodeDirective(out.Payload, h)
}
func (c *Client) EvaluateWebRequest(ctx context.Context, in Evaluation) (icap.Decision, error) {
	out, err := c.call(ctx, Evaluate, in)
	if err != nil {
		return icap.Decision{}, err
	}
	d, err := decodeDecision(out.Payload, in)
	if d.DecisionID != out.DecisionID {
		return icap.Decision{}, ErrRejected
	}
	return d, err
}
func (c *Client) ConfirmWebRelease(ctx context.Context, in bridge.ReleaseClaim) (bridge.ReleasePermit, error) {
	out, err := c.call(ctx, Release, in)
	if err != nil {
		return bridge.ReleasePermit{}, err
	}
	if out.DecisionID != in.DecisionID {
		return bridge.ReleasePermit{}, ErrRejected
	}
	return decodePermit(out.Payload, in)
}
func (c *Client) ReportWebForward(ctx context.Context, in bridge.ForwardReport) (bridge.ResultReceipt, error) {
	out, err := c.call(ctx, Forward, in)
	if err != nil {
		return bridge.ResultReceipt{}, err
	}
	if out.DecisionID != in.DecisionID {
		return bridge.ResultReceipt{}, ErrRejected
	}
	return decodeReceipt(out.Payload, in)
}

// Evaluate adapts the coordinator's owned in-memory request to metadata. No
// BudgetLease pointer, cancellation context or body can cross the IPC boundary.
func (c *Client) Evaluate(ctx context.Context, in icap.Evaluation) (icap.Decision, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || in.Request.Cancellation != nil && in.Request.Cancellation.Err() != nil {
		return icap.Decision{}, ErrRejected
	}
	remaining := time.Until(in.Request.Deadline) / time.Millisecond
	if remaining < 1 || remaining > 60000 {
		return icap.Decision{}, ErrRejected
	}
	if in.EntityBytes != uint64(in.Context.BodyBytes) || in.RawDigest != in.Request.Binding.RawDigest {
		return icap.Decision{}, ErrRejected
	}
	e := Evaluation{Preview: in.Preview, Runtime: c.runtime, Binding: in.Request.Binding, Context: in.Context, LeaseID: in.Request.LeaseID, CompleteRaw: true, RemainingMS: uint32(remaining), Result: in.Result, Failure: in.Failure}
	return c.EvaluateWebRequest(ctx, e)
}
