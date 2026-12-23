package engine

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

var ErrWebRelease = errors.New("WEB_RELEASE_REJECTED")

// WebPendingDecision is metadata only. The existing gate evidence store owns
// evidence; the body Budget owns memory; M2 owns session/conntrack lifetime.
type WebPendingDecision struct {
	Runtime                            bridge.RuntimeBinding
	Binding                            bridge.ApprovedBinding
	LeaseID, DecisionID, PendingTicket string
	EvaluationDigest                   string
	Allow                              bool
	Deadline                           time.Time
}
type webReleaseRecord struct {
	decision                             WebPendingDecision
	permit                               bridge.ReleasePermit
	issued, terminal, drained, cancelled bool
	reports                              []bridge.ForwardReport // at most STARTED + terminal; exact retry only
	expires                              time.Time
	node                                 *list.Element
}
type WebBarrier struct {
	ID             string
	Previous, Next uint64
}

// WebDrainReceipt must be obtained through an authenticated runtime control
// channel. It attests that the named connector has stopped admitting writes and
// drained/revoked old permits, including requests whose result report was lost.
// Neither elapsed time nor packet ACCEPT can manufacture this acknowledgment.
type WebDrainReceipt struct {
	BarrierID                       string
	Runtime                         bridge.RuntimeBinding
	Quiesced                        bool
	WritablePermits, InFlightWrites uint64
}
type WebReleaseStats struct {
	Records, Pending, Issued, Terminal, Unresolved int
	Barrier                                        bool
}

type ReleaseLedger struct {
	mu              sync.Mutex
	limit           int
	retention       time.Duration
	peers           map[bridge.RuntimeBinding]struct{}
	engine          string
	generation      uint64
	records         map[string]*webReleaseRecord
	order           *list.List
	barrier         *WebBarrier
	barrierComplete bool
	now             func() time.Time
}

func webID() (string, error) {
	var v [16]byte
	if _, err := rand.Read(v[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(v[:]), nil
}
func releasePeers(peers []bridge.RuntimeBinding) (map[bridge.RuntimeBinding]struct{}, string, uint64, error) {
	if len(peers) < 1 || len(peers) > 64 {
		return nil, "", 0, ErrWebRelease
	}
	out := make(map[bridge.RuntimeBinding]struct{}, len(peers))
	engine := peers[0].EngineInstanceID
	generation := uint64(peers[0].Generation)
	for _, p := range peers {
		if p.Validate() != nil || p.EngineInstanceID != engine || uint64(p.Generation) != generation {
			return nil, "", 0, ErrWebRelease
		}
		if _, ok := out[p]; ok {
			return nil, "", 0, ErrWebRelease
		}
		out[p] = struct{}{}
	}
	return out, engine, generation, nil
}
func NewReleaseLedger(peers []bridge.RuntimeBinding, limit int, retention time.Duration) (*ReleaseLedger, error) {
	registered, engine, generation, err := releasePeers(peers)
	if err != nil || limit < 1 || limit > 10000 || retention < time.Minute || retention > 24*time.Hour {
		return nil, ErrWebRelease
	}
	return &ReleaseLedger{limit: limit, retention: retention, peers: registered, engine: engine, generation: generation, records: make(map[string]*webReleaseRecord), order: list.New(), now: time.Now}, nil
}
func validPending(d WebPendingDecision, now time.Time) bool {
	b := d.Binding
	if d.Runtime.Validate() != nil || !domain.ValidGateInstanceID(b.RequestID) || !domain.ValidGateInstanceID(b.ConnectionID) || b.RuntimeEpoch != d.Runtime.RuntimeEpoch || b.Generation != d.Runtime.Generation || !domain.ValidGateInstanceID(d.LeaseID) || !domain.ValidGateInstanceID(d.DecisionID) || !validWebHash(b.RawDigest) || d.EvaluationDigest != "" && !validWebHash(d.EvaluationDigest) || b.EntityBytes > 1<<20 || !now.Before(d.Deadline) || d.Deadline.Sub(now) > 60*time.Second {
		return false
	}
	return d.Allow && domain.ValidGateInstanceID(d.PendingTicket) || !d.Allow && d.PendingTicket == ""
}

// LookupEvaluation returns metadata for an exact retry only. Returning the
// original pending ticket does not re-arm an issued or consumed write permit.
func (l *ReleaseLedger) LookupEvaluation(runtime bridge.RuntimeBinding, requestID, digest string) (WebPendingDecision, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.records[requestID]
	if r == nil {
		return WebPendingDecision{}, false, nil
	}
	if l.barrier != nil || r.cancelled || r.drained || r.decision.Runtime != runtime || !validWebHash(digest) || r.decision.EvaluationDigest != digest || !l.now().Before(r.decision.Deadline) {
		return WebPendingDecision{}, true, ErrWebRelease
	}
	return r.decision, true, nil
}
func validWebHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (l *ReleaseLedger) Register(d WebPendingDecision) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.barrier != nil || !validPending(d, now) {
		return ErrWebRelease
	}
	if _, ok := l.peers[d.Runtime]; !ok {
		return ErrWebRelease
	}
	if existing := l.records[d.Binding.RequestID]; existing != nil {
		if existing.decision == d && !existing.cancelled {
			return nil
		}
		return ErrWebRelease
	}
	if len(l.records) >= l.limit {
		return ErrWebRelease
	} // no eviction of writable/in-flight entries
	r := &webReleaseRecord{decision: d, terminal: !d.Allow, expires: now.Add(l.retention)}
	r.node = l.order.PushBack(d.Binding.RequestID)
	l.records[d.Binding.RequestID] = r
	return nil
}

// Cancel prevents release after a failed evidence write. It cannot retract an
// already-issued capability; that requires the runtime drain protocol.
func (l *ReleaseLedger) Cancel(requestID, decisionID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.records[requestID]; r != nil && r.decision.DecisionID == decisionID && !r.issued {
		r.cancelled = true
	}
}

// Confirm linearizes grant registration with BeginBarrier. Recheck must only
// read the engine's current in-memory policy/session/source-block snapshot; it
// must not perform IPC, wait for workers, or acquire activation's write lock.
// The adapter must bind that recheck to this exact decision/connection.
func (l *ReleaseLedger) Confirm(ctx context.Context, in bridge.ReleaseClaim, recheck func() error) (bridge.ReleasePermit, error) {
	if ctx == nil || recheck == nil || ctx.Err() != nil {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	r := l.records[in.Binding.RequestID]
	if l.barrier != nil || r == nil || r.cancelled || r.terminal || r.drained || !r.decision.Allow || !now.Before(r.decision.Deadline) || r.decision.Runtime != in.Runtime || r.decision.Binding != in.Binding || r.decision.DecisionID != in.DecisionID || r.decision.PendingTicket != in.PendingTicket || r.decision.LeaseID != in.LeaseID {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	if _, ok := l.peers[in.Runtime]; !ok {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	if r.issued {
		return bridge.ReleasePermit{}, ErrWebRelease
	} // never issue a second write capability
	if recheck() != nil || ctx.Err() != nil {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	remaining := r.decision.Deadline.Sub(l.now()) / time.Millisecond
	if remaining < 1 {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	if remaining > 2000 {
		remaining = 2000
	}
	id, err := webID()
	if err != nil {
		return bridge.ReleasePermit{}, ErrWebRelease
	}
	r.permit = bridge.ReleasePermit{Runtime: in.Runtime, Binding: in.Binding, PermitID: id, ExpiresInMS: uint32(remaining)}
	r.issued = true
	return r.permit, nil
}

func cloneForward(v bridge.ForwardReport) bridge.ForwardReport {
	if v.ResponseStatus != nil {
		n := *v.ResponseStatus
		v.ResponseStatus = &n
	}
	if v.ResponseComplete != nil {
		n := *v.ResponseComplete
		v.ResponseComplete = &n
	}
	return v
}
func sameForward(a, b bridge.ForwardReport) bool {
	if (a.ResponseStatus == nil) != (b.ResponseStatus == nil) || (a.ResponseComplete == nil) != (b.ResponseComplete == nil) {
		return false
	}
	if a.ResponseStatus != nil && *a.ResponseStatus != *b.ResponseStatus {
		return false
	}
	if a.ResponseComplete != nil && *a.ResponseComplete != *b.ResponseComplete {
		return false
	}
	a.ResponseStatus = nil
	b.ResponseStatus = nil
	a.ResponseComplete = nil
	b.ResponseComplete = nil
	return a == b
}

func (l *ReleaseLedger) Report(in bridge.ForwardReport) (bridge.ResultReceipt, error) {
	if in.Validate() != nil {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.records[in.RequestID]
	if r == nil || r.decision.Runtime != in.Runtime || r.decision.DecisionID != in.DecisionID || r.decision.Binding.ConnectionID != in.ConnectionID {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	receipt := bridge.ResultReceipt{Runtime: in.Runtime, RequestID: in.RequestID, ReportID: in.ReportID, Sequence: in.Sequence, Accepted: true, Terminal: in.Terminal}
	for _, prior := range r.reports {
		if prior.ReportID == in.ReportID || prior.Sequence == in.Sequence {
			if sameForward(prior, in) {
				receipt.Duplicate = true
				return receipt, nil
			}
			return bridge.ResultReceipt{}, ErrWebRelease
		}
	}
	if len(r.reports) >= 2 || len(r.reports) > 0 && r.reports[len(r.reports)-1].Terminal || !r.decision.Allow {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	if in.Sequence != bridge.Uint64(len(r.reports)+1) {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	if in.State != "NOT_ATTEMPTED" && (!r.issued || in.PermitID != r.permit.PermitID) {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	if len(r.reports) > 0 && (in.State == "NOT_ATTEMPTED" || in.RequestBytesAttempted < r.reports[len(r.reports)-1].RequestBytesAttempted) {
		return bridge.ResultReceipt{}, ErrWebRelease
	}
	r.reports = append(r.reports, cloneForward(in))
	if in.Terminal {
		r.terminal = true
		r.expires = l.now().Add(l.retention)
	}
	return receipt, nil
}

func (l *ReleaseLedger) BeginBarrier(ctx context.Context, next uint64) (WebBarrier, error) {
	if ctx == nil || ctx.Err() != nil {
		return WebBarrier{}, ErrWebRelease
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if next == 0 {
		return WebBarrier{}, ErrWebRelease
	}
	if l.barrier != nil {
		if l.barrier.Next == next {
			return *l.barrier, nil
		}
		return WebBarrier{}, ErrWebRelease
	}
	id, err := webID()
	if err != nil {
		return WebBarrier{}, ErrWebRelease
	}
	b := WebBarrier{ID: id, Previous: l.generation, Next: next}
	l.barrier = &b
	l.barrierComplete = false
	for _, r := range l.records {
		if !r.issued && !r.terminal {
			r.cancelled = true
		}
	}
	return b, nil
}

func (l *ReleaseLedger) CompleteBarrier(ctx context.Context, b WebBarrier, acks []WebDrainReceipt) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrWebRelease
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.barrier == nil || *l.barrier != b || len(acks) != len(l.peers) {
		return ErrWebRelease
	}
	seen := make(map[bridge.RuntimeBinding]bool, len(acks))
	for _, a := range acks {
		if _, ok := l.peers[a.Runtime]; !ok || seen[a.Runtime] || a.BarrierID != b.ID || !a.Quiesced || a.WritablePermits != 0 || a.InFlightWrites != 0 {
			return ErrWebRelease
		}
		seen[a.Runtime] = true
	}
	return l.finishBarrierLocked(seen)
}

// The owner has either collected all receipts or proved the sole writer
// and its descendants exited. This never publishes a new generation.
func (l *ReleaseLedger) finishBarrierLocked(seen map[bridge.RuntimeBinding]bool) error {
	// Preserve UNKNOWN issued entries as evidence; authenticated draining only
	// removes their ability to block activation, not the fact a report was lost.
	for _, r := range l.records {
		if _, ok := seen[r.decision.Runtime]; ok {
			r.drained = true
		}
	}
	l.barrierComplete = true
	return nil
}

// Publish is called only after kernel/components accept the new descriptor.
// CompleteBarrier alone never opens permissions for the new generation.
func (l *ReleaseLedger) Publish(b WebBarrier, peers []bridge.RuntimeBinding) error {
	registered, engine, generation, err := releasePeers(peers)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.barrier == nil || *l.barrier != b || !l.barrierComplete || generation != b.Next || engine != l.engine {
		return ErrWebRelease
	}
	l.peers = registered
	l.generation = generation
	l.barrier = nil
	l.barrierComplete = false
	return nil
}

// Expire scans at most budget entries. Issued but unresolved requests are never
// erased merely because a ticket/TTL expired: they may already be writing.
// This method has no authority over body quota or conntrack/session lifetime.
func (l *ReleaseLedger) Expire(now time.Time, budget int) (expired, removed int) {
	if budget < 1 {
		return
	}
	if budget > 1024 {
		budget = 1024
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	count := l.order.Len()
	if count < budget {
		budget = count
	}
	for i := 0; i < budget; i++ {
		node := l.order.Front()
		id := node.Value.(string)
		r := l.records[id]
		if !r.issued && !r.terminal && !r.cancelled && !now.Before(r.decision.Deadline) {
			r.cancelled = true
			expired++
		}
		if !now.Before(r.expires) && (!r.issued || r.terminal || r.drained) {
			delete(l.records, id)
			l.order.Remove(node)
			removed++
		} else {
			l.order.MoveToBack(node)
		}
	}
	return
}
func (l *ReleaseLedger) Snapshot() WebReleaseStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := WebReleaseStats{Records: len(l.records), Barrier: l.barrier != nil}
	for _, r := range l.records {
		if r.terminal {
			out.Terminal++
		} else if r.issued {
			out.Issued++
			if !r.drained {
				out.Unresolved++
			}
		} else if !r.cancelled {
			out.Pending++
		}
	}
	return out
}
