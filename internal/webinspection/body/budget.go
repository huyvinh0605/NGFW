package body

import (
	"errors"
	"net/netip"
	"sync"
)

var (
	ErrLimits   = errors.New("WEB_LIMITS_INVALID")
	ErrCapacity = errors.New("WEB_QUEUE_FULL")
	ErrOwner    = errors.New("WEB_LEASE_OWNER_INVALID")
)

// Limits are effective request limits, not client-supplied lengths. The hard
// maxima match the Squid connector and the existing request gate decoder.
type Limits struct {
	HeaderBytes, RawBytes, DecodedBytes, MaxRatio int
}

func (l Limits) valid() bool {
	return l.HeaderBytes > 0 && l.HeaderBytes <= 64<<10 && l.RawBytes > 0 && l.RawBytes <= 1<<20 &&
		l.DecodedBytes > 0 && l.DecodedBytes <= 4<<20 && l.MaxRatio > 0 && l.MaxRatio <= 100
}

type HeaderFacts struct {
	Bytes             int
	DeclaredBodyBytes *uint64
}

// Reservation includes raw/ICAP/Squid copies, decoded/worker copies, bounded
// header/JSON serialization and decoder scratch. Counters describe aggregate
// application reservations; native library contexts are reserved at prepare.
// Private fields prevent callers bypassing EstimateRequestReservation.
type Reservation struct {
	raw, decoded uint64
	limits       Limits
}

func (r Reservation) Bytes() (raw, decoded uint64) { return r.raw, r.decoded }

func EstimateRequestReservation(h HeaderFacts, l Limits) (Reservation, error) {
	if !l.valid() || h.Bytes < 1 || h.Bytes > l.HeaderBytes || h.DeclaredBodyBytes != nil && *h.DeclaredBodyBytes > uint64(l.RawBytes) {
		return Reservation{}, ErrLimits
	}
	// Validate all operands before arithmetic. Even a declared empty body does
	// not reduce the reservation: a framing violation must not overrun a lease.
	return Reservation{
		// Concurrent sender/receiver JSON escaping, parsed/normalized headers,
		// C header copies, URI envelopes and the two bounded Squid BodyPipes.
		raw: 4*(uint64(l.RawBytes)+1) + 24*uint64(l.HeaderBytes) + 256<<10,
		// Parent normalized view, worker attachment, native request stream,
		// processor/body-variable copies and a native temporary. Parser/rules
		// structures additionally require a supervisor process memory ceiling.
		decoded: 6*(uint64(l.DecodedBytes)+1) + 128<<10,
		limits:  l,
	}, nil
}

type BudgetLimits struct {
	Active, PerClient      int
	RawBytes, DecodedBytes uint64
}

type Usage struct {
	Requests, Clients      int
	RawBytes, DecodedBytes uint64
}

type Budget struct {
	mu      sync.Mutex
	limits  BudgetLimits
	usage   Usage
	clients map[netip.Addr]int
}

func NewBudget(l BudgetLimits) (*Budget, error) {
	if l.Active < 1 || l.Active > 128 || l.PerClient < 1 || l.PerClient > l.Active ||
		l.RawBytes == 0 || l.RawBytes > 1<<30 || l.DecodedBytes == 0 || l.DecodedBytes > 1<<30 {
		return nil, ErrLimits
	}
	return &Budget{limits: l, clients: make(map[netip.Addr]int)}, nil
}

// Owner is a per-request capability shared only with the designated consumer.
// Roles are fixed so child references cannot grow with arbitrary caller input.
type Owner struct {
	Role  OwnerRole
	Token string
}
type OwnerRole uint8

const (
	ConnectorOwner OwnerRole = iota + 1
	ICAPOwner
	NativeOwner
	ReplayOwner
)

func (o Owner) valid() bool {
	if o.Role < ConnectorOwner || o.Role > ReplayOwner || len(o.Token) != 32 {
		return false
	}
	for _, c := range o.Token {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type ownerState struct {
	token    string
	released bool
}
type BudgetLease struct {
	budget      *Budget
	client      netip.Addr
	reservation Reservation
	owners      map[OwnerRole]ownerState
	released    bool
}

func (b *Budget) Reserve(client netip.Addr, r Reservation, owner Owner) (*BudgetLease, error) {
	if b == nil || !client.IsValid() || !client.Is4() || !owner.valid() || !r.limits.valid() || r.raw == 0 || r.decoded == 0 {
		return nil, ErrLimits
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.usage.Requests >= b.limits.Active || b.clients[client] >= b.limits.PerClient ||
		r.raw > b.limits.RawBytes-b.usage.RawBytes || r.decoded > b.limits.DecodedBytes-b.usage.DecodedBytes {
		return nil, ErrCapacity
	}
	b.usage.Requests++
	b.usage.RawBytes += r.raw
	b.usage.DecodedBytes += r.decoded
	b.clients[client]++
	b.usage.Clients = len(b.clients)
	return &BudgetLease{budget: b, client: client, reservation: r, owners: map[OwnerRole]ownerState{owner.Role: {token: owner.Token}}}, nil
}

func (b *Budget) Snapshot() Usage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usage
}

// Retain must happen before sharing a view with a new consumer. A released
// role cannot be reacquired, including after a late native callback.
func (l *BudgetLease) Retain(from, to Owner) error {
	if l == nil || l.budget == nil || !from.valid() || !to.valid() {
		return ErrOwner
	}
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	f, ok := l.owners[from.Role]
	if l.released || !ok || f.released || f.token != from.Token {
		return ErrOwner
	}
	if prior, exists := l.owners[to.Role]; exists {
		if prior.token == to.Token && !prior.released {
			return nil
		}
		return ErrOwner
	}
	l.owners[to.Role] = ownerState{token: to.Token}
	return nil
}

func (l *BudgetLease) Limits(owner Owner) (Limits, error) {
	if l == nil || l.budget == nil || !owner.valid() {
		return Limits{}, ErrOwner
	}
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	o, ok := l.owners[owner.Role]
	if l.released || !ok || o.released || o.token != owner.Token {
		return Limits{}, ErrOwner
	}
	return l.reservation.limits, nil
}

// Release is an acknowledgement that this consumer has stopped using its
// bytes. In particular, a native timeout is NOT an acknowledgement of reap.
func (l *BudgetLease) Release(owner Owner) error {
	if l == nil || l.budget == nil || !owner.valid() {
		return ErrOwner
	}
	b := l.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := l.owners[owner.Role]
	if !ok || o.token != owner.Token {
		return ErrOwner
	}
	if o.released {
		return nil
	}
	o.released = true
	l.owners[owner.Role] = o
	for _, ref := range l.owners {
		if !ref.released {
			return nil
		}
	}
	l.released = true
	b.usage.Requests--
	b.usage.RawBytes -= l.reservation.raw
	b.usage.DecodedBytes -= l.reservation.decoded
	b.clients[l.client]--
	if b.clients[l.client] == 0 {
		delete(b.clients, l.client)
	}
	b.usage.Clients = len(b.clients)
	return nil
}
