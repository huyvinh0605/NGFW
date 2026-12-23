package bridge

import (
	"context"
	"time"
)

// Implemented by the authenticated engine IPC adapter; never by a rules or
// policy evaluator in the broker. Missing capability is unavailable, not ALLOW.
type ReleaseGate interface {
	ConfirmWebRelease(context.Context, ReleaseClaim) (ReleasePermit, error)
}
type ForwardGate interface {
	ReportWebForward(context.Context, ForwardReport) (ResultReceipt, error)
}

func (b *Broker) AuthorizeWrite(ctx context.Context, in ReleaseClaim) (ReleasePermit, error) {
	gate, ok := b.gate.(ReleaseGate)
	if !ok || ctx == nil || ctx.Err() != nil || in.Runtime != b.runtime {
		return ReleasePermit{}, ErrProtocol
	}
	b.mu.Lock()
	r := b.requests[in.Binding.RequestID]
	if !b.matchesRelease(r, in) {
		b.mu.Unlock()
		return ReleasePermit{}, ErrProtocol
	}
	complete := r.completion
	b.mu.Unlock()
	// The last ICAP write and a new Unix RPC can race on different goroutines.
	// Wait for the coordinator's explicit delivery result, never infer it from
	// the presence of a decision or a packet-level acknowledgement.
	select {
	case <-complete:
	case <-ctx.Done():
		return ReleasePermit{}, ctx.Err()
	}
	b.mu.Lock()
	if !b.matchesRelease(r, in) || !r.delivered || r.releaseAttempted {
		b.mu.Unlock()
		return ReleasePermit{}, ErrProtocol
	}
	r.releaseAttempted = true
	b.mu.Unlock()
	permit, err := gate.ConfirmWebRelease(ctx, in)
	b.mu.Lock()
	defer b.mu.Unlock()
	// An ambiguous/failed exchange is consumed; do not call the engine again or
	// generate another origin attempt. Its ledger records any issued grant.
	if err != nil || ctx.Err() != nil || !b.matchesRelease(r, in) || !validResult(AuthorizeWrite, Result{DecisionID: in.DecisionID, Payload: permit}, b.runtime) || permit.Binding != in.Binding {
		return ReleasePermit{}, ErrProtocol
	}
	return permit, nil
}
func (b *Broker) matchesRelease(r *brokerRequest, in ReleaseClaim) bool {
	if b.quiescing || r == nil || b.requests[in.Binding.RequestID] != r || r.cleaned || !r.claimed || r.decision == nil || r.decision.Action != "ALLOW" || r.decision.DecisionID != in.DecisionID || r.decision.PendingTicket != in.PendingTicket || r.lease.LeaseID != in.LeaseID || r.lease.ConnectionID != in.Binding.ConnectionID || in.Binding.RuntimeEpoch != b.runtime.RuntimeEpoch || in.Binding.Generation != b.runtime.Generation || r.decision.RawDigest != in.Binding.RawDigest || r.decision.EntityBytes != uint64(in.Binding.EntityBytes) || !time.Now().Before(r.claim.Deadline) {
		return false
	}
	c := b.connections[r.begin.ConnectionID]
	return c != nil && c.ready && !c.closed
}

func (b *Broker) ReportForward(ctx context.Context, in ForwardReport) (ResultReceipt, error) {
	gate, ok := b.gate.(ForwardGate)
	if !ok || ctx == nil || ctx.Err() != nil {
		return ResultReceipt{}, ErrProtocol
	}
	r := in.Runtime
	if r.EngineInstanceID != b.runtime.EngineInstanceID || r.RuntimeEpoch != b.runtime.RuntimeEpoch || r.WorkerEpoch != b.runtime.WorkerEpoch || r.Generation > b.runtime.Generation {
		return ResultReceipt{}, ErrProtocol
	}
	// Engine owns retained decision evidence even after request buffers retire.
	receipt, err := gate.ReportWebForward(ctx, in)
	if err != nil || ctx.Err() != nil || !validResult(ForwardResult, Result{DecisionID: in.DecisionID, Payload: receipt}, r) || receipt.RequestID != in.RequestID || receipt.ReportID != in.ReportID || receipt.Sequence != in.Sequence || receipt.Terminal != in.Terminal {
		return ResultReceipt{}, ErrProtocol
	}
	return receipt, nil
}

func (b *Broker) HandleBridge(ctx context.Context, op Operation, input any) (Result, error) {
	switch v := input.(type) {
	case ConnectionOpen:
		if op != OpenConnection {
			break
		}
		g, err := b.OpenConnection(ctx, v)
		return Result{DecisionID: g.DecisionID, Payload: g.Decision}, err
	case RequestBegin:
		if op != BeginRequest {
			break
		}
		l, err := b.BeginRequest(ctx, v)
		return Result{Payload: l}, err
	case ReleaseClaim:
		if op != AuthorizeWrite {
			break
		}
		p, err := b.AuthorizeWrite(ctx, v)
		return Result{DecisionID: v.DecisionID, Payload: p}, err
	case ForwardReport:
		if op != ForwardResult {
			break
		}
		r, err := b.ReportForward(ctx, v)
		return Result{DecisionID: v.DecisionID, Payload: r}, err
	case LeaseRelease:
		if op != ReleaseLease {
			break
		}
		r, err := b.ReleaseLease(v)
		return Result{Payload: r}, err
	case ConnectionClose:
		if op != CloseConnection {
			break
		}
		r, err := b.ClosePeerConnection(v)
		return Result{Payload: r}, err
	}
	return Result{}, ErrProtocol
}

var _ Handler = (*Broker)(nil)
