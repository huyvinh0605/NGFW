package completion

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection/internalchannel"
)

var (
	ErrRetired      = errors.New("UIE_ATTEMPT_RETIRED")
	ErrRegistryFull = errors.New("GATE_QUEUE_FULL")
)

type RegistryConfig struct {
	Plan                             domain.UnifiedInspectionPlan
	Namespace                        string
	MaxPending, MaxEntries, MaxBytes int
	RetryWindow                      time.Duration
}

// Registry owns bounded request metadata and terminal evidence. It is a local
// trusted-control component, not a sensor or an authenticated IPC endpoint.
// Only a verified sensor adapter may call Acknowledge/Publish. No production
// adapter is wired to these operations yet.
type Registry struct {
	mu            sync.Mutex
	config        RegistryConfig
	entries       map[string]*registration
	active, bytes int
	closed        bool
}

type registration struct {
	binding                         internalchannel.Binding
	deadline, retainUntil           time.Time
	acknowledged, terminal, retired bool
	sequence                        uint64
	result                          internalchannel.Receipt
	ready                           chan struct{}
}

func NewRegistry(c RegistryConfig) (*Registry, error) {
	if !c.Plan.Valid() || c.Namespace == "" || len(c.Namespace) > 128 || c.MaxPending < 1 || c.MaxPending > 1024 ||
		c.MaxEntries < c.MaxPending || c.MaxEntries > 4096 || c.MaxBytes < MaxFrame || c.MaxBytes > 64<<20 ||
		c.RetryWindow <= 0 || c.RetryWindow > 30*time.Second {
		return nil, ErrProtocol
	}
	return &Registry{config: c, entries: make(map[string]*registration)}, nil
}

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (r *Registry) Reserve(ctx context.Context, b internalchannel.Binding) error {
	if ctx == nil {
		return ErrProtocol
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	src, e1 := netip.ParseAddrPort(b.Source)
	dst, e2 := netip.ParseAddrPort(b.Destination)
	if b.Plan != r.config.Plan || b.NetworkNamespace != r.config.Namespace || b.Family != "IPv4" ||
		!validHex(b.RequestID, 32) || !validHex(b.AttemptID, 32) || !validHex(b.SHA256, 64) ||
		!validHex(b.Identity.ConnectionID, 32) || b.Identity.RequestOrdinal == 0 ||
		b.Identity.PolicyID != b.Plan.PolicyID || b.Identity.ConfigGeneration != b.Plan.ConfigGeneration ||
		b.Bytes < 1 || b.Bytes > 4<<20 || b.RemainingBudgetMS == 0 || b.RemainingBudgetMS > 30000 ||
		e1 != nil || e2 != nil || !src.Addr().Is4() || !dst.Addr().Is4() || !src.Addr().IsLoopback() ||
		!dst.Addr().IsLoopback() || src.Addr() == dst.Addr() || src.Port() == 0 || dst.Port() == 0 {
		return ErrProtocol
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrRetired
	}
	now := time.Now()
	r.sweep(now)
	if old := r.entries[b.AttemptID]; old != nil {
		if old.retired {
			return ErrRetired
		}
		if old.binding != b {
			return ErrProtocol
		}
		return nil // retransmit does not extend the original deadline
	}
	// Queue IDs do not partition Suricata flow identity. Retain tuple fencing
	// through the retirement window as well, so a late flow event cannot be
	// rebound to a new attempt after kernel port reuse.
	for _, old := range r.entries {
		if old.binding.Source == b.Source && old.binding.Destination == b.Destination {
			return ErrProtocol
		}
	}
	if r.active >= r.config.MaxPending || len(r.entries) >= r.config.MaxEntries || b.Bytes+MaxFrame > r.config.MaxBytes-r.bytes {
		return ErrRegistryFull
	}
	deadline := now.Add(time.Duration(b.RemainingBudgetMS) * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	r.entries[b.AttemptID] = &registration{binding: b, deadline: deadline, retainUntil: deadline.Add(r.config.RetryWindow), ready: make(chan struct{})}
	r.active++
	r.bytes += b.Bytes + MaxFrame
	return nil
}

func (r *Registry) Acknowledge(b internalchannel.Binding) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err := r.find(b)
	if err != nil {
		return err
	}
	e.acknowledged = true
	return nil
}

// Publish copies bounded evidence once. It never interprets HTTP/ACK telemetry
// as completion. Full receipt validation remains with the channel and Engine.
// Duplicate terminal deliveries are rejected so they cannot replace a DENY.
func (r *Registry) Publish(sequence uint64, result internalchannel.Receipt) error {
	if sequence == 0 || len(result.Alerts) > 128 || len(result.CoverageFlags) > 16 || len(result.ObservedSHA256) > 64 {
		return ErrProtocol
	}
	for _, f := range result.CoverageFlags {
		if len(f) > 64 {
			return ErrProtocol
		}
	}
	for _, a := range result.Alerts {
		if len(a.SignatureID) > 32 || len(a.Detector) > 32 || len(a.Message) > 512 || len(a.Category) > 128 || len(a.Action) > 32 || len(a.Severity) > 16 || len(a.Timestamp) > 64 {
			return ErrProtocol
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err := r.find(result.Binding)
	if err != nil {
		return err
	}
	if !e.acknowledged || e.terminal {
		return ErrProtocol
	}
	result.Alerts = append([]domain.RequestAlert(nil), result.Alerts...)
	result.CoverageFlags = append([]string(nil), result.CoverageFlags...)
	e.result = result
	e.sequence = sequence
	e.terminal = true
	close(e.ready)
	return nil
}

func (r *Registry) Wait(ctx context.Context, b internalchannel.Binding) (internalchannel.Receipt, error) {
	if ctx == nil {
		return internalchannel.Receipt{}, ErrProtocol
	}
	r.mu.Lock()
	e, err := r.find(b)
	if err != nil {
		r.mu.Unlock()
		return internalchannel.Receipt{}, err
	}
	deadline, ready := e.deadline, e.ready
	r.mu.Unlock()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	select {
	case <-ctx.Done():
		r.Cancel(b)
		return internalchannel.Receipt{}, ctx.Err()
	case <-ready:
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, err = r.find(b)
	if err != nil {
		return internalchannel.Receipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return internalchannel.Receipt{}, err
	}
	result := e.result
	result.Alerts = append([]domain.RequestAlert(nil), result.Alerts...)
	result.CoverageFlags = append([]string(nil), result.CoverageFlags...)
	r.retire(e)
	return result, nil
}

func (r *Registry) Cancel(b internalchannel.Binding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.entries[b.AttemptID]; e != nil && e.binding == b {
		r.retire(e)
	}
}

func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for _, e := range r.entries {
		r.retire(e)
	}
}

func (r *Registry) Usage() (int, int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweep(time.Now())
	return r.active, r.bytes, len(r.entries)
}

func (r *Registry) find(b internalchannel.Binding) (*registration, error) {
	if r.closed {
		return nil, ErrRetired
	}
	e := r.entries[b.AttemptID]
	if e == nil || e.binding != b {
		return nil, ErrProtocol
	}
	if !time.Now().Before(e.deadline) {
		r.retire(e)
	}
	if e.retired {
		return nil, ErrRetired
	}
	return e, nil
}

func (r *Registry) retire(e *registration) {
	if e.retired {
		return
	}
	e.retired = true
	if !e.terminal {
		close(e.ready)
	}
	e.result = internalchannel.Receipt{}
	r.active--
	r.bytes -= e.binding.Bytes + MaxFrame
}

func (r *Registry) sweep(now time.Time) {
	for id, e := range r.entries {
		if !now.Before(e.deadline) {
			r.retire(e)
		}
		if e.retired && !now.Before(e.retainUntil) {
			delete(r.entries, id)
		}
	}
}
