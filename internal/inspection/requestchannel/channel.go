// Package requestchannel implements the experimental internal TCP inspection
// transport. It does not implement a Suricata request-completion barrier and is
// deliberately not selected by the production RuntimeBuilder.
package requestchannel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/requestpcap"
	"github.com/kltngfw/ngfw/internal/inspection/requestworker"
)

var (
	// Reuse the existing Request Gate error contract during the experiment.
	// Equal error text alone would lose queue-full diagnostics in the proxy.
	ErrUnavailable = requestworker.ErrUnavailable
	ErrCapacity    = requestworker.ErrQueueFull
	ErrMismatch    = errors.New("GATE_EVE_MISMATCH")
)

// Binding is local control-plane metadata; none is added to HTTP headers.
// Epoch is the sensor incarnation, Generation is the immutable gate generation.
type Binding struct {
	ChannelID, RequestID, Epoch, RulesetID, RulesetHash, Digest string
	Generation                                                  uint64
	Local, Remote                                               netip.AddrPort
	Bytes                                                       int
	Deadline                                                    time.Time
}

// Receipt must originate from a trusted adapter AFTER a proven sensor detection
// barrier. HTTP/ACK/flow events alone cannot be converted into a Receipt.
type Receipt struct {
	Binding   Binding
	Completed bool
	Alerts    []domain.RequestAlert
}

type pending struct {
	binding   Binding
	result    chan Receipt
	submitted bool
}

// Coordinator is a bounded single-use correlation table. Submit is a trusted
// in-process control boundary, not an unauthenticated network endpoint.
type Coordinator struct {
	mu     sync.Mutex
	limit  int
	jobs   map[string]*pending
	done   chan struct{}
	closed bool
}

func NewCoordinator(limit int) (*Coordinator, error) {
	if limit < 1 || limit > 1024 {
		return nil, ErrCapacity
	}
	return &Coordinator{limit: limit, jobs: make(map[string]*pending), done: make(chan struct{})}, nil
}

// Close retires this sensor incarnation. Pending requests fail immediately;
// the same coordinator cannot be reused after a restart or generation change.
// Only the inspection copies are canceled; downstream sessions are untouched.
func (c *Coordinator) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.done)
	}
}

func (c *Coordinator) usable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

func (c *Coordinator) begin(b Binding) (*pending, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrUnavailable
	}
	if len(c.jobs) >= c.limit {
		return nil, ErrCapacity
	}
	if _, exists := c.jobs[b.ChannelID]; exists {
		return nil, ErrMismatch
	}
	p := &pending{binding: b, result: make(chan Receipt, 1)}
	c.jobs[b.ChannelID] = p
	return p, nil
}

func (c *Coordinator) end(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.jobs, id)
}

// Lookup binds a trusted sensor-side observation to an outstanding connection.
// A successful lookup alone says nothing about inspection completion.
func (c *Coordinator) Lookup(local, remote netip.AddrPort) (Binding, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Binding{}, false
	}
	for _, p := range c.jobs {
		if p.binding.Local == local && p.binding.Remote == remote && time.Now().Before(p.binding.Deadline) {
			return p.binding, true
		}
	}
	return Binding{}, false
}

func (c *Coordinator) Submit(r Receipt) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.jobs[r.Binding.ChannelID]
	if c.closed || p == nil || p.submitted || r.Binding != p.binding || !r.Completed ||
		!time.Now().Before(p.binding.Deadline) || len(r.Alerts) > 128 {
		return ErrMismatch
	}
	for _, a := range r.Alerts {
		if len(a.SignatureID) > 32 || len(a.Message) > 512 || len(a.Category) > 128 || len(a.Action) > 32 || len(a.Severity) > 16 || len(a.Timestamp) > 64 || len(a.Detector) > 32 {
			return ErrMismatch
		}
	}
	r.Alerts = append([]domain.RequestAlert(nil), r.Alerts...)
	p.submitted = true
	p.result <- r
	return nil
}

type Config struct {
	Endpoint                      netip.AddrPort
	Epoch, RulesetID, RulesetHash string
	Generation                    uint64
	MaxInFlight, MaxBytes         int
	Timeout                       time.Duration
}

type Inspector struct {
	config        Config
	coordinator   *Coordinator
	mu            sync.Mutex
	active, bytes int
}

func New(config Config, coordinator *Coordinator) (*Inspector, error) {
	// Initial implementation is loopback-only. Veth destinations require an
	// explicit deployment design, not DNS resolution or arbitrary remote hosts.
	if coordinator == nil || !config.Endpoint.IsValid() || !config.Endpoint.Addr().IsLoopback() || config.Endpoint.Port() == 0 ||
		config.Epoch == "" || config.Generation == 0 || config.RulesetID == "" || len(config.RulesetHash) != 64 ||
		config.MaxInFlight < 1 || config.MaxInFlight > 1024 || config.MaxBytes < 1 || config.MaxBytes > 64<<20 ||
		config.Timeout <= 0 || config.Timeout > 30*time.Second {
		return nil, ErrUnavailable
	}
	if _, err := hex.DecodeString(config.RulesetHash); err != nil {
		return nil, ErrUnavailable
	}
	return &Inspector{config: config, coordinator: coordinator}, nil
}

func (i *Inspector) Usage() (int, int) { i.mu.Lock(); defer i.mu.Unlock(); return i.active, i.bytes }

func (i *Inspector) InspectRequest(ctx context.Context, id string, request inspection.GateHTTPRequest) (result domain.RequestInspectionResult, resultErr error) {
	started := time.Now()
	defer func() { result.DurationMS = time.Since(started).Milliseconds() }()
	result = domain.RequestInspectionResult{RequestID: id, Coverage: domain.RequestCoverageUnavailable,
		ErrorCode: "GATE_SENSOR_UNAVAILABLE", RulesetID: i.config.RulesetID, RulesetHash: i.config.RulesetHash}
	if ctx == nil || len(id) != 32 {
		return result, ErrMismatch
	}
	if _, err := hex.DecodeString(id); err != nil {
		return result, ErrMismatch
	}
	ctx, cancel := context.WithTimeout(ctx, i.config.Timeout)
	defer cancel()
	if !i.coordinator.usable() {
		return result, ErrUnavailable
	}
	// Interrupt blocked connect/write as well as the final receipt wait when
	// this incarnation is retired. Join the watcher on every return path.
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-i.coordinator.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer func() { cancel(); <-watcherDone }()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	size, err := requestpcap.HTTPSize(request)
	if err != nil {
		return result, err
	}
	i.mu.Lock()
	if i.active >= i.config.MaxInFlight || size > i.config.MaxBytes-i.bytes {
		i.mu.Unlock()
		result.ErrorCode = "GATE_QUEUE_FULL"
		return result, ErrCapacity
	}
	i.active++
	i.bytes += size
	i.mu.Unlock()
	defer func() { i.mu.Lock(); i.active--; i.bytes -= size; i.mu.Unlock() }()
	wire, err := requestpcap.HTTPBytes(request)
	if err != nil {
		return result, err
	}
	if len(wire) != size {
		return result, ErrMismatch
	}
	sum := sha256.Sum256(wire)
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return result, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", i.config.Endpoint.String())
	if err != nil {
		return result, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return result, err
	}
	b := Binding{ChannelID: hex.EncodeToString(nonce[:]), RequestID: id, Epoch: i.config.Epoch, RulesetID: i.config.RulesetID,
		RulesetHash: i.config.RulesetHash, Generation: i.config.Generation, Digest: hex.EncodeToString(sum[:]),
		Bytes: len(wire), Local: local, Remote: i.config.Endpoint, Deadline: deadline}
	p, err := i.coordinator.begin(b)
	if err != nil {
		if errors.Is(err, ErrCapacity) {
			result.ErrorCode = "GATE_QUEUE_FULL"
		}
		return result, err
	}
	defer i.coordinator.end(b.ChannelID)
	// No retry/replay on ambiguous send: exactly one connection per inspection.
	for len(wire) > 0 {
		n, e := conn.Write(wire)
		if e != nil {
			return result, e
		}
		if n == 0 {
			return result, io.ErrShortWrite
		}
		wire = wire[n:]
	}
	// Finish only the internal copy's write side. Drain the small synthetic
	// response concurrently so the TCP stack can finish the connection without
	// an unread-response reset. Neither EOF nor this response is a verdict.
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.CloseWrite(); err != nil {
			return result, err
		}
	}
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		_, _ = io.Copy(io.Discard, io.LimitReader(conn, 4096))
	}()
	defer func() { _ = conn.Close(); <-drainDone }()
	select {
	case <-ctx.Done():
		if !i.coordinator.usable() {
			return result, ErrUnavailable
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.ErrorCode = "GATE_INSPECTION_TIMEOUT"
		}
		return result, ctx.Err()
	case receipt := <-p.result:
		if !i.coordinator.usable() || ctx.Err() != nil || !time.Now().Before(deadline) || receipt.Binding != b {
			return result, ErrMismatch
		}
		result.Completed = true
		result.Coverage = domain.CoverageComplete
		result.ErrorCode = ""
		result.Alerts = receipt.Alerts
		result.DurationMS = time.Since(started).Milliseconds()
		return result, nil
	}
}
