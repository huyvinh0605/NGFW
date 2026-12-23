package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// ConnectionGrant is local authenticated engine output, never decoded from a
// Squid frame. The broker stores only this runtime context, not a policy copy
// or an independent M2/conntrack session. Release still needs engine approval.
type ConnectionGrant struct {
	Decision                   ConnectionDecision
	DecisionID                 string
	ProfileDigest, RulesDigest string
	Limits                     body.Limits
	RequestTimeout             time.Duration
}

type ConnectionGate interface {
	OpenWebConnection(context.Context, ConnectionOpen) (ConnectionGrant, error)
}

type brokerConnection struct {
	facts               ConnectionOpen
	grant               ConnectionGrant
	ready, closed       bool
	lastMaster, ordinal Uint64
}
type brokerRequest struct {
	begin                                 RequestBegin
	lease                                 RequestLease
	claim                                 icap.ClaimedRequest
	connector                             body.Owner
	claimed, finished, delivered, cleaned bool
	decision                              *icap.Decision
	completion                            chan struct{}
	releaseAttempted                      bool
	cancel                                context.CancelFunc
}

// Broker owns bounded request metadata and references in the shared body
// Budget. Connection lifetime in RuntimeStore remains exclusively owned by M2.
// A broker instance is immutable for one registered runtime generation.
type Broker struct {
	mu                          sync.Mutex
	runtime                     RuntimeBinding
	budget                      *body.Budget
	gate                        ConnectionGate
	maxConnections, maxRequests int
	connections                 map[string]*brokerConnection
	requests                    map[string]*brokerRequest
	tickets                     map[string]*brokerRequest
	retired                     map[string]LeaseRelease
	closed                      map[string]time.Time
	retiredOrder                []string
	quiescing                   bool
}

func NewBroker(runtime RuntimeBinding, budget *body.Budget, gate ConnectionGate, connections, requests int) (*Broker, error) {
	if runtime.Validate() != nil || budget == nil || gate == nil || connections < 1 || connections > 4096 || requests < 1 || requests > 128 {
		return nil, ErrProtocol
	}
	return &Broker{runtime: runtime, budget: budget, gate: gate, maxConnections: connections, maxRequests: requests,
		connections: make(map[string]*brokerConnection), requests: make(map[string]*brokerRequest), tickets: make(map[string]*brokerRequest), retired: make(map[string]LeaseRelease), closed: make(map[string]time.Time)}, nil
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func sameConnection(a, b ConnectionOpen) bool {
	if a.IsTLS == nil || b.IsTLS == nil || *a.IsTLS != *b.IsTLS {
		return false
	}
	a.IsTLS = nil
	b.IsTLS = nil
	return a == b
}

func (b *Broker) OpenConnection(ctx context.Context, in ConnectionOpen) (ConnectionGrant, error) {
	if ctx == nil || ctx.Err() != nil || in.Runtime != b.runtime || in.IsTLS == nil || !domain.ValidGateInstanceID(in.ConnectionID) || !ipv4(in.SourceIP) {
		return ConnectionGrant{}, ErrProtocol
	}
	// Copy pointer-valued input before retaining it; callers cannot mutate the
	// remembered immutable tuple by changing their decoded Boolean.
	tls := *in.IsTLS
	in.IsTLS = &tls
	b.mu.Lock()
	if b.quiescing {
		b.mu.Unlock()
		return ConnectionGrant{}, ErrProtocol
	}
	if expiry, ok := b.closed[in.ConnectionID]; ok && time.Now().Before(expiry) {
		b.mu.Unlock()
		return ConnectionGrant{}, ErrProtocol
	}
	if prior := b.connections[in.ConnectionID]; prior != nil {
		if prior.ready && !prior.closed && sameConnection(prior.facts, in) {
			g := prior.grant
			b.mu.Unlock()
			return g, nil
		}
		b.mu.Unlock()
		return ConnectionGrant{}, ErrProtocol
	}
	if len(b.connections) >= b.maxConnections {
		b.mu.Unlock()
		return ConnectionGrant{}, body.ErrCapacity
	}
	c := &brokerConnection{facts: in}
	b.connections[in.ConnectionID] = c
	b.mu.Unlock()
	grant, err := b.gate.OpenWebConnection(ctx, in) // never hold broker lock across IPC
	b.mu.Lock()
	defer b.mu.Unlock()
	if err != nil || ctx.Err() != nil || b.quiescing || c.closed || b.connections[in.ConnectionID] != c {
		if b.connections[in.ConnectionID] == c {
			delete(b.connections, in.ConnectionID)
		}
		return ConnectionGrant{}, ErrProtocol
	}
	if !validResult(OpenConnection, Result{DecisionID: grant.DecisionID, Payload: grant.Decision}, b.runtime) || grant.Decision.ConnectionID != in.ConnectionID {
		delete(b.connections, in.ConnectionID)
		return ConnectionGrant{}, ErrProtocol
	}
	switch grant.Decision.Action {
	case "BLOCK":
		delete(b.connections, in.ConnectionID)
		return grant, nil
	case "BYPASS", "METADATA_ONLY":
		if !tls {
			delete(b.connections, in.ConnectionID)
			return ConnectionGrant{}, ErrProtocol
		}
	case "DECRYPT", "PLAIN_HTTP":
		if tls != (grant.Decision.Action == "DECRYPT") || !digest(grant.ProfileDigest) || !digest(grant.RulesDigest) ||
			grant.RequestTimeout < time.Millisecond || grant.RequestTimeout > 60*time.Second || grant.RequestTimeout%time.Millisecond != 0 {
			delete(b.connections, in.ConnectionID)
			return ConnectionGrant{}, ErrProtocol
		}
		if _, err := body.EstimateRequestReservation(body.HeaderFacts{Bytes: 1}, grant.Limits); err != nil {
			delete(b.connections, in.ConnectionID)
			return ConnectionGrant{}, err
		}
	}
	c.grant = grant
	c.ready = true
	return grant, nil
}

func sameBegin(a, b RequestBegin) bool {
	if (a.DeclaredBodyBytes == nil) != (b.DeclaredBodyBytes == nil) {
		return false
	}
	if a.DeclaredBodyBytes != nil && *a.DeclaredBodyBytes != *b.DeclaredBodyBytes {
		return false
	}
	a.DeclaredBodyBytes = nil
	b.DeclaredBodyBytes = nil
	return a == b
}

func (b *Broker) BeginRequest(ctx context.Context, in RequestBegin) (RequestLease, error) {
	if ctx == nil || ctx.Err() != nil || in.Runtime != b.runtime || in.MasterTransactionID == 0 || in.Attempt != 1 || !digest(in.HeaderDigest) || in.HeaderBytes == 0 || in.HeaderBytes > 65536 {
		return RequestLease{}, ErrProtocol
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.connections[in.ConnectionID]
	if b.quiescing || c == nil || !c.ready || c.closed || c.grant.Decision.ConnectionTicket != in.ConnectionTicket || (c.grant.Decision.Action != "DECRYPT" && c.grant.Decision.Action != "PLAIN_HTTP") {
		return RequestLease{}, ErrProtocol
	}
	for _, r := range b.requests {
		if r.begin.ConnectionID == in.ConnectionID && r.begin.MasterTransactionID == in.MasterTransactionID {
			if sameBegin(r.begin, in) && !r.cleaned && !r.finished && time.Now().Before(r.claim.Deadline) {
				return r.lease, nil
			}
			return RequestLease{}, ErrProtocol
		}
	}
	// High water mark prevents an evicted old transaction from allocating again.
	if in.MasterTransactionID <= c.lastMaster || c.ordinal == ^Uint64(0) {
		return RequestLease{}, ErrProtocol
	}
	if len(b.requests) >= b.maxRequests {
		return RequestLease{}, body.ErrCapacity
	}
	var declared *uint64
	if in.DeclaredBodyBytes != nil {
		v := uint64(*in.DeclaredBodyBytes)
		declared = &v
		copy := *in.DeclaredBodyBytes
		in.DeclaredBodyBytes = &copy
	}
	reservation, err := body.EstimateRequestReservation(body.HeaderFacts{Bytes: int(in.HeaderBytes), DeclaredBodyBytes: declared}, c.grant.Limits)
	if err != nil {
		return RequestLease{}, err
	}
	ids := [4]string{}
	for i := range ids {
		ids[i], err = newID()
		if err != nil {
			return RequestLease{}, ErrProtocol
		}
	}
	owner := body.Owner{Role: body.ConnectorOwner, Token: ids[1]}
	lease, err := b.budget.Reserve(netip.MustParseAddr(c.facts.SourceIP), reservation, owner)
	if err != nil {
		return RequestLease{}, err
	}
	c.lastMaster = in.MasterTransactionID
	c.ordinal++
	grant := RequestLease{Runtime: b.runtime, ConnectionID: in.ConnectionID, RequestID: ids[0], RequestOrdinal: c.ordinal, LeaseID: ids[1], ICAPTicket: ids[2], HeldCapacityBytes: Uint64(c.grant.Limits.RawBytes), RequestTimeoutMS: uint32(c.grant.RequestTimeout / time.Millisecond)}
	scheme := "http"
	if *c.facts.IsTLS {
		scheme = "https"
	}
	claim := icap.ClaimedRequest{Binding: waf.Binding{RequestID: ids[0], ConnectionID: in.ConnectionID, RuntimeEpoch: b.runtime.RuntimeEpoch, WorkerEpoch: b.runtime.WorkerEpoch, Generation: b.runtime.Generation, ProfileDigest: c.grant.ProfileDigest, RulesDigest: c.grant.RulesDigest}, Lease: lease, Owner: body.Owner{Role: body.ICAPOwner, Token: ids[3]}, Scheme: scheme, ClientIP: c.facts.SourceIP, ClientPort: c.facts.SourcePort, ServerIP: c.grant.Decision.UpstreamIP, ServerPort: c.grant.Decision.UpstreamPort, Deadline: time.Now().Add(c.grant.RequestTimeout)}
	var cancel context.CancelFunc
	claim.LeaseID, claim.Ordinal = ids[1], uint64(c.ordinal)
	claim.Cancellation, cancel = context.WithCancel(context.Background())
	r := &brokerRequest{begin: in, lease: grant, claim: claim, connector: owner, completion: make(chan struct{}), cancel: cancel}
	b.requests[ids[0]] = r
	b.tickets[ids[2]] = r
	return grant, nil
}

func (b *Broker) ClaimICAP(ctx context.Context, ticket, headerDigest string) (icap.ClaimedRequest, error) {
	if ctx == nil || ctx.Err() != nil {
		return icap.ClaimedRequest{}, ErrProtocol
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.tickets[ticket]
	if b.quiescing || r == nil || r.claimed || r.cleaned || r.begin.HeaderDigest != headerDigest || !time.Now().Before(r.claim.Deadline) {
		return icap.ClaimedRequest{}, ErrProtocol
	}
	c := b.connections[r.begin.ConnectionID]
	if c == nil || c.closed {
		return icap.ClaimedRequest{}, ErrProtocol
	}
	if err := r.claim.Lease.Retain(r.connector, r.claim.Owner); err != nil {
		return icap.ClaimedRequest{}, err
	}
	r.claimed = true
	return r.claim, nil
}

func sameClaim(a, b icap.ClaimedRequest) bool {
	// Body/inspection digests are filled by the coordinator after the claim.
	a.Binding.RawDigest = ""
	a.Binding.InspectionDigest = ""
	b.Binding.RawDigest = ""
	b.Binding.InspectionDigest = ""
	return a == b
}

func (b *Broker) BindDecision(ctx context.Context, claim icap.ClaimedRequest, d icap.Decision) error {
	if ctx == nil || ctx.Err() != nil || d.Validate() != nil {
		return ErrProtocol
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.requests[claim.Binding.RequestID]
	if b.quiescing || r == nil || !r.claimed || r.finished || r.cleaned || !sameClaim(r.claim, claim) || !time.Now().Before(r.claim.Deadline) {
		return ErrProtocol
	}
	c := b.connections[r.begin.ConnectionID]
	if c == nil || c.closed {
		return ErrProtocol
	}
	if d.Action == "ALLOW" && (d.RawDigest != claim.Binding.RawDigest || d.EntityBytes > uint64(r.lease.HeldCapacityBytes)) {
		return ErrProtocol
	}
	if r.decision != nil {
		if *r.decision == d {
			return nil
		}
		return ErrProtocol
	}
	copy := d
	r.decision = &copy
	return nil
}

func (b *Broker) FinishICAP(claim icap.ClaimedRequest, delivered bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.requests[claim.Binding.RequestID]
	if r == nil || !r.claimed || !sameClaim(r.claim, claim) || r.finished {
		return
	}
	r.finished = true
	close(r.completion)
	r.delivered = delivered && r.decision != nil
	// The ICAP coordinator, not this metadata callback, releases its bytes.
	if !r.delivered {
		r.decision = nil
	}
	b.retire(r)
}

func (b *Broker) ReleaseLease(in LeaseRelease) (LeaseReceipt, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if in.Runtime != b.runtime {
		return LeaseReceipt{}, ErrProtocol
	}
	r := b.requests[in.RequestID]
	if r == nil {
		if prior, ok := b.retired[in.RequestID]; ok && prior == in {
			return LeaseReceipt{in.Runtime, in.ConnectionID, in.RequestID, in.LeaseID, true, true}, nil
		}
		return LeaseReceipt{}, ErrProtocol
	}
	if r.lease.ConnectionID != in.ConnectionID || r.lease.LeaseID != in.LeaseID {
		return LeaseReceipt{}, ErrProtocol
	}
	duplicate := r.cleaned
	if err := r.claim.Lease.Release(r.connector); err != nil {
		return LeaseReceipt{}, err
	}
	r.cleaned = true
	r.cancel()
	b.retire(r)
	return LeaseReceipt{in.Runtime, in.ConnectionID, in.RequestID, in.LeaseID, true, duplicate}, nil
}

func (b *Broker) retire(r *brokerRequest) {
	if !r.cleaned || r.claimed && !r.finished {
		return
	}
	r.cancel()
	if len(b.retiredOrder) >= b.maxRequests {
		delete(b.retired, b.retiredOrder[0])
		b.retiredOrder = b.retiredOrder[1:]
	}
	id := r.lease.RequestID
	b.retired[id] = LeaseRelease{b.runtime, r.lease.ConnectionID, id, r.lease.LeaseID}
	b.retiredOrder = append(b.retiredOrder, id)
	delete(b.requests, id)
	delete(b.tickets, r.lease.ICAPTicket)
}

// CloseConnection revokes future claims; it is never evidence that buffers or
// a worker were reaped, and never deletes an M2 session or conntrack entry.
func (b *Broker) CloseConnection(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeConnectionLocked(id)
}
func (b *Broker) closeConnectionLocked(id string) {
	if c := b.connections[id]; c != nil {
		c.closed = true
		delete(b.connections, id)
		for _, r := range b.requests {
			if r.begin.ConnectionID == id {
				r.cancel()
			}
		}
	}
}

// Quiesce blocks new reservations/claims/decisions without releasing quota.
func (b *Broker) Quiesce() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.quiescing = true
	for _, r := range b.requests {
		r.cancel()
	}
}

// ReleaseReapedConnector is a local supervisor call, never a wire operation.
// The caller must have reaped the registered Squid process. Only its buffer
// references are released; ICAP/native owners still acknowledge independently.
func (b *Broker) ReleaseReapedConnector(runtime RuntimeBinding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.quiescing || runtime != b.runtime {
		return ErrProtocol
	}
	for _, r := range b.requests {
		if err := r.claim.Lease.Release(r.connector); err != nil {
			return err
		}
		r.cleaned = true
		r.cancel()
		b.retire(r)
	}
	for id := range b.connections {
		b.closeConnectionLocked(id)
	}
	return nil
}

var _ icap.TicketBroker = (*Broker)(nil)
