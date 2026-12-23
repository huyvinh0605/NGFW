package waf

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

var (
	ErrUnavailable = errors.New("WEB_WORKER_UNAVAILABLE")
	ErrReapPending = errors.New("WEB_WORKER_REAP_PENDING")
)

// Process owns one authenticated private worker socket and one child process.
// Wait must return only after OS reap. Kill must target that owned incarnation,
// never a PID obtained from an incoming job. The supervisor supplies this seam.
// Successful result delivery acknowledges transaction/attachment destruction.
type Process interface {
	Connection() net.Conn
	Kill() error
	Wait() error
}

type ArtifactIdentity struct {
	RuntimeEpoch, ProfileDigest, RulesDigest, LibraryDigest, LibraryVersion string
}

func (a ArtifactIdentity) valid() bool {
	return domain.ValidGateInstanceID(a.RuntimeEpoch) && hash(a.ProfileDigest) && hash(a.RulesDigest) && hash(a.LibraryDigest) && a.LibraryVersion == "3.0.18"
}

type WorkerReceipt struct {
	Artifacts ArtifactIdentity
	Epoch     string
}

// Spawn must authenticate peer credentials/incarnation and complete the native
// load handshake within ctx before returning. Even on failure, any owned child
// must be returned so Start can quarantine/reap it. It must not log raw rules.
type Spawn func(ctx context.Context, slot int) (Process, WorkerReceipt, error)

type PoolConfig struct {
	Count, Pending int
	Limits         WorkerLimits
	Artifacts      ArtifactIdentity
}

type slot struct {
	process                   Process
	conn                      net.Conn
	epoch                     string
	busy, quarantined, reaped bool
	lease                     *body.BudgetLease
	owner                     body.Owner
	done                      chan struct{}
}

type Pool struct {
	mu                     sync.Mutex
	config                 PoolConfig
	started, ready, closed bool
	pending                int
	slots                  []*slot
	changed                chan struct{}
	startDone              chan struct{}
}

type PoolStatus struct {
	Ready                                    bool
	Idle, Busy, Pending, Quarantined, Reaped int
}

func NewPool(c PoolConfig) (*Pool, error) {
	if c.Count < 1 || c.Count > 16 || c.Pending < 0 || c.Pending > 128 || !c.Artifacts.valid() {
		return nil, ErrUnavailable
	}
	if _, err := c.Limits.headerCap(); err != nil {
		return nil, err
	}
	return &Pool{config: c, changed: make(chan struct{})}, nil
}

// signalLocked broadcasts to a bounded set of callers without a goroutine per
// queued body. Bodies remain under their existing Admission/ICAP reservations.
func (p *Pool) signalLocked() { close(p.changed); p.changed = make(chan struct{}) }

func (p *Pool) Start(ctx context.Context, spawn Spawn) error {
	if ctx == nil || spawn == nil {
		return ErrUnavailable
	}
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return ErrUnavailable
	}
	p.started = true
	p.startDone = make(chan struct{})
	p.mu.Unlock()
	defer close(p.startDone)
	epochs := map[string]bool{}
	for i := 0; i < p.config.Count; i++ {
		if ctx.Err() != nil {
			p.stopAll()
			return ctx.Err()
		}
		proc, receipt, err := spawn(ctx, i)
		var s *slot
		if proc != nil {
			s = &slot{process: proc, conn: proc.Connection(), epoch: receipt.Epoch, done: make(chan struct{})}
			p.mu.Lock()
			p.slots = append(p.slots, s)
			closed := p.closed
			p.mu.Unlock()
			go p.wait(s)
			if closed {
				p.quarantine(s)
				return ErrUnavailable
			}
		}
		if err != nil || s == nil || s.conn == nil || receipt.Artifacts != p.config.Artifacts || !domain.ValidGateInstanceID(receipt.Epoch) || epochs[receipt.Epoch] || ctx.Err() != nil {
			p.stopAll()
			return ErrUnavailable
		}
		epochs[receipt.Epoch] = true
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrUnavailable
	}
	for _, s := range p.slots {
		if s.reaped || s.quarantined {
			p.mu.Unlock()
			p.stopAll()
			return ErrUnavailable
		}
	}
	p.ready = true
	p.signalLocked()
	p.mu.Unlock()
	return nil
}

func (p *Pool) wait(s *slot) {
	_ = s.process.Wait() // Exit status is not evidence; OS reap is the ownership fact.
	p.mu.Lock()
	s.reaped = true
	s.quarantined = true
	p.ready = false
	lease, owner := s.lease, s.owner
	s.lease = nil
	p.signalLocked()
	p.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
	}
	if lease != nil {
		_ = lease.Release(owner)
	}
	close(s.done)
}

func (p *Pool) quarantine(s *slot) {
	p.mu.Lock()
	reaped := s.reaped
	s.quarantined = true
	p.ready = false
	p.signalLocked()
	p.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
	}
	if !reaped {
		_ = s.process.Kill()
	}
}

func (p *Pool) stopAll() {
	p.mu.Lock()
	p.closed = true
	p.ready = false
	slots := append([]*slot(nil), p.slots...)
	p.signalLocked()
	p.mu.Unlock()
	for _, s := range slots {
		p.quarantine(s)
	}
}

// Stop rejects new jobs and signals all owned children without waiting. A
// supervisor stops every profile before waiting on any one profile's reaper.
// Capacity/leases still belong to those processes until Close/Wait complete.
func (p *Pool) Stop() { p.stopAll() }

func (p *Pool) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrUnavailable
	}
	p.stopAll()
	p.mu.Lock()
	startDone := p.startDone
	p.mu.Unlock()
	if startDone != nil {
		select {
		case <-startDone:
		case <-ctx.Done():
			return ErrReapPending
		}
	}
	p.mu.Lock()
	slots := append([]*slot(nil), p.slots...)
	p.mu.Unlock()
	for _, s := range slots {
		select {
		case <-s.done:
		case <-ctx.Done():
			return ErrReapPending
		}
	}
	return nil
}

func (p *Pool) acquire(ctx context.Context) (*slot, error) {
	p.mu.Lock()
	queued := false
	defer func() {
		if queued {
			p.pending--
		}
		p.mu.Unlock()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !p.ready || p.closed {
			return nil, ErrUnavailable
		}
		for _, s := range p.slots {
			if !s.busy && !s.quarantined && !s.reaped {
				s.busy = true
				return s, nil
			}
		}
		if !queued {
			if p.pending >= p.config.Pending {
				return nil, body.ErrCapacity
			}
			p.pending++
			queued = true
		}
		notify := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-notify:
		}
		p.mu.Lock()
	}
}

// Inspect borrows job.Body synchronously. No automatic retry: after a broken
// exchange the slot is killed, and its NativeOwner lease survives until Wait.
// A late response cannot enter another request or revive a quarantined slot.
func (p *Pool) Inspect(ctx context.Context, job WorkerJob, lease *body.BudgetLease, from, native body.Owner) (InspectionResult, error) {
	if p == nil || ctx == nil || lease == nil || native.Role != body.NativeOwner || from.Role == body.NativeOwner || job.Header.Binding.RuntimeEpoch != p.config.Artifacts.RuntimeEpoch || job.Header.Binding.ProfileDigest != p.config.Artifacts.ProfileDigest || job.Header.Binding.RulesDigest != p.config.Artifacts.RulesDigest {
		return InspectionResult{}, ErrUnavailable
	}
	limits, err := lease.Limits(from)
	if err != nil {
		return InspectionResult{}, err
	}
	// The per-request reservation may be smaller than the pool's hard ceiling.
	effective := WorkerLimits{HeaderBytes: limits.HeaderBytes, URLBytes: p.config.Limits.URLBytes, DecodedBytes: limits.DecodedBytes}
	if effective.HeaderBytes > p.config.Limits.HeaderBytes {
		effective.HeaderBytes = p.config.Limits.HeaderBytes
	}
	if effective.DecodedBytes > p.config.Limits.DecodedBytes {
		effective.DecodedBytes = p.config.Limits.DecodedBytes
	}
	if err := ValidateWorkerJob(job, effective); err != nil {
		return InspectionResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(job.Header.RemainingMS)*time.Millisecond)
	defer cancel()
	s, err := p.acquire(ctx)
	if err != nil {
		return InspectionResult{}, err
	}
	p.mu.Lock()
	if p.closed || s.reaped || s.quarantined {
		s.busy = false
		p.signalLocked()
		p.mu.Unlock()
		return InspectionResult{}, ErrUnavailable
	}
	if err = lease.Retain(from, native); err != nil {
		s.busy = false
		p.signalLocked()
		p.mu.Unlock()
		return InspectionResult{}, err
	}
	s.lease = lease
	s.owner = native
	p.mu.Unlock()
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline) / time.Millisecond
	if remaining < 1 {
		p.quarantine(s)
		return InspectionResult{}, context.DeadlineExceeded
	}
	job.Header.RemainingMS = uint32(remaining)
	// Closing the owned socket interrupts Go I/O; killing/reaping, rather than
	// goroutine cancellation, stops native execution and releases its memory.
	stop := context.AfterFunc(ctx, func() { p.quarantine(s) })
	if err = s.conn.SetDeadline(deadline); err == nil {
		err = WriteWorkerJob(s.conn, job, p.config.Limits)
	}
	var result InspectionResult
	if err == nil {
		result, err = ReadWorkerResult(s.conn, job.Header.Binding)
	}
	stopped := stop()
	if err != nil || !stopped || ctx.Err() != nil {
		p.quarantine(s)
		if ctx.Err() != nil {
			return InspectionResult{}, ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return InspectionResult{}, context.DeadlineExceeded
		}
		if err != nil {
			return InspectionResult{}, err
		}
		return InspectionResult{}, ErrUnavailable
	}
	p.mu.Lock()
	if s.quarantined || s.reaped || p.closed {
		p.mu.Unlock()
		p.quarantine(s)
		return InspectionResult{}, ErrUnavailable
	}
	// Reply means the worker destroyed its transaction and cleared attachment.
	s.lease = nil
	_ = lease.Release(native)
	s.busy = false
	p.signalLocked()
	p.mu.Unlock()
	return result, nil
}

func (p *Pool) Snapshot() PoolStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := PoolStatus{Ready: p.ready, Pending: p.pending}
	for _, s := range p.slots {
		switch {
		case s.reaped:
			out.Reaped++
		case s.quarantined:
			out.Quarantined++
		case s.busy:
			out.Busy++
		default:
			out.Idle++
		}
	}
	return out
}
