package keepalived

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

type monitorClock struct {
	start time.Time
	shift atomic.Int64
}

func (c *monitorClock) Now() time.Time {
	return c.start.Add(time.Since(c.start) + time.Duration(c.shift.Load()))
}
func (c *monitorClock) BoottimeNS() int64 { return int64(time.Since(c.start)) + c.shift.Load() }

type monitorBackend struct {
	mu                 sync.Mutex
	c                  domain.Config
	g                  ns.Generation
	clock              ns.Clock
	role               VRRPState
	busy               bool
	calls, authorities atomic.Int64
	callback           func(context.Context)
}

func (b *monitorBackend) authority(context.Context) (StatusAuthority, error) {
	b.authorities.Add(1)
	b.mu.Lock()
	defer b.mu.Unlock()
	return StatusAuthority{Generation: b.g, ConfigDigest: ns.ConfigDigest(b.c), InFlight: b.busy}, nil
}
func (b *monitorBackend) Status(ctx context.Context) (domain.HAStatus, error) {
	b.calls.Add(1)
	b.mu.Lock()
	c, g, role, callback := b.c, b.g, b.role, b.callback
	b.mu.Unlock()
	if callback != nil {
		callback(ctx)
	}
	if e := ctx.Err(); e != nil {
		return domain.HAStatus{}, e
	}
	return MapStatus(c, g, validObservation(c, g, role, b.clock), b.clock)
}

type monitorEvents struct {
	opens, closes atomic.Int64
	unavailable   atomic.Bool
	batches       chan EventBatch
}
type monitorStream struct {
	source *monitorEvents
	closed atomic.Bool
}

func (f *monitorEvents) Open(ctx context.Context) (EventStream, error) {
	f.opens.Add(1)
	if f.unavailable.Load() {
		return nil, errors.New("unavailable")
	}
	return &monitorStream{source: f}, ctx.Err()
}
func (s *monitorStream) Read(ctx context.Context) (EventBatch, error) {
	if s.closed.Load() {
		return EventBatch{}, errors.New("closed")
	}
	t := time.NewTimer(30 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return EventBatch{}, ctx.Err()
	case b := <-s.source.batches:
		return b, nil
	case <-t.C:
		return EventBatch{}, nil
	}
}
func (s *monitorStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.source.closes.Add(1)
	}
	return nil
}
func monitorFixture(t *testing.T) (*Monitor, *monitorBackend, *monitorEvents, *monitorClock) {
	t.Helper()
	clock := &monitorClock{start: time.Now()}
	b := &monitorBackend{c: fixture(), g: 2, clock: clock, role: StateBackup}
	f := &monitorEvents{batches: make(chan EventBatch, 1)}
	m, e := NewMonitor(MonitorOptions{Backend: b, Events: f, Clock: clock, Authority: b.authority})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Configure(b.c, b.g); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	return m, b, f, clock
}
func runMonitorTest(t *testing.T, m *Monitor) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case e := <-done:
				if e != nil && !errors.Is(e, context.Canceled) {
					t.Error(e)
				}
			case <-time.After(time.Second):
				t.Error("worker did not join")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}
func monitorEventually(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("monitor condition timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func awaitRole(t *testing.T, m *Monitor, role string) domain.HAStatus {
	t.Helper()
	var result domain.HAStatus
	monitorEventually(t, func() bool {
		s, e := m.Status(context.Background())
		result = s
		return e == nil && len(s.Groups) > 0 && s.Groups[0].State == role
	})
	return result
}
func TestMonitorDisabledAndCachedReadsNeverStartSources(t *testing.T) {
	m, b, f, _ := monitorFixture(t)
	for i := 0; i < 100; i++ {
		_, _ = m.Status(context.Background())
	}
	if b.calls.Load() != 0 || f.opens.Load() != 0 {
		t.Fatal("status started IO")
	}
	c := fixture()
	c.NetworkServices = nil
	if e := m.Configure(c, 3); e != nil {
		t.Fatal(e)
	}
	stop := runMonitorTest(t, m)
	for i := 0; i < 100; i++ {
		s, e := m.Status(context.Background())
		if e != nil || s.Subsystem.State != "DISABLED" {
			t.Fatal(s, e)
		}
	}
	stop()
	if b.calls.Load() != 0 || b.authorities.Load() != 0 || f.opens.Load() != 0 {
		t.Fatal("disabled worker started IO")
	}
}
func TestMonitorCachesImmutableFreshStatusAndExpiresAssertions(t *testing.T) {
	m, b, f, clock := monitorFixture(t)
	stop := runMonitorTest(t, m)
	s := awaitRole(t, m, "BACKUP")
	s.Groups[0].Addresses[0] = "203.0.113.100/32"
	s.Groups[0].State = "MASTER"
	again, e := m.Status(context.Background())
	if e != nil || again.Groups[0].State != "BACKUP" || again.Groups[0].Addresses[0] != "10.10.0.10/24" {
		t.Fatal("cache alias", again, e)
	}
	// Prevent a concurrent authoritative refresh while deliberately aging time.
	b.mu.Lock()
	clock.shift.Add(int64(6 * time.Second))
	stale, e := m.Status(context.Background())
	b.mu.Unlock()
	if e == nil || stale.Subsystem.Operational || stale.Subsystem.Applied || stale.Groups[0].State != "UNKNOWN" || stale.Groups[0].VIPPresent || !stale.Groups[0].Stale {
		t.Fatal(stale, e)
	}
	stop()
	calls, opens := b.calls.Load(), f.opens.Load()
	for i := 0; i < 100; i++ {
		s, e := m.Status(context.Background())
		if e == nil || s.Subsystem.State != "UNKNOWN" {
			t.Fatal(s, e)
		}
	}
	if b.calls.Load() != calls || f.opens.Load() != opens || f.closes.Load() != 1 {
		t.Fatal("stopped read started IO or leaked FIFO")
	}
}
func TestMonitorCoalescesFIFOAndNeverTrustsNotificationRole(t *testing.T) {
	m, b, f, _ := monitorFixture(t)
	runMonitorTest(t, m)
	awaitRole(t, m, "BACKUP")
	before := b.calls.Load()
	event, e := DecodeEvent([]byte("INSTANCE \"ngfw_vrrp_ha1\" MASTER 100\n"))
	if e != nil {
		t.Fatal(e)
	}
	batch := EventBatch{Events: make([]VRRPTransition, maxBatchEvents)}
	for i := range batch.Events {
		batch.Events[i] = event
	}
	f.batches <- batch
	monitorEventually(t, func() bool { return m.Stats().Records == maxBatchEvents })
	s, e := m.Status(context.Background())
	if e == nil || s.Groups[0].State != "UNKNOWN" || s.Groups[0].VIPPresent {
		t.Fatal("FIFO asserted role", s, e)
	}
	awaitRole(t, m, "BACKUP")
	if b.calls.Load()-before > 2 {
		t.Fatal("notification per process invocation", b.calls.Load()-before)
	}
	foreign := event
	foreign.Name, foreign.ID = "ngfw_vrrp_foreign", "foreign"
	f.batches <- EventBatch{Events: []VRRPTransition{foreign}, Invalid: 1, Overflow: true}
	monitorEventually(t, func() bool { return m.Stats().Invalid == 2 && m.Stats().Overflows == 1 })
}
func TestMonitorRecoversSilentChangesWithoutFIFO(t *testing.T) {
	m, b, f, clock := monitorFixture(t)
	f.unavailable.Store(true)
	runMonitorTest(t, m)
	awaitRole(t, m, "BACKUP")
	b.mu.Lock()
	b.role = StateMaster
	b.mu.Unlock()
	clock.shift.Add(int64(3 * time.Second))
	awaitRole(t, m, "MASTER")
	if m.Stats().FIFOState != "UNAVAILABLE" {
		t.Fatal(m.Stats())
	}
}
func TestMonitorDiscardsLateGenerationAndChecksAuthorityAroundIO(t *testing.T) {
	m, b, f, _ := monitorFixture(t)
	entered := make(chan struct{})
	var once sync.Once
	b.callback = func(ctx context.Context) { once.Do(func() { close(entered); <-ctx.Done() }) }
	runMonitorTest(t, m)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no refresh")
	}
	b.mu.Lock()
	b.g = 3
	b.role = StateFault
	b.callback = nil
	c := b.c
	b.mu.Unlock()
	if e := m.Configure(c, 3); e != nil {
		t.Fatal(e)
	}
	s := awaitRole(t, m, "FAULT")
	if s.Groups[0].Generation != 3 {
		t.Fatal("late result entered new cache", s)
	}
	if e := m.Configure(c, 2); e == nil {
		t.Fatal("generation regressed")
	}
	changed := c
	changed.NetworkServices = domain.CloneNetworkServices(c.NetworkServices)
	changed.NetworkServices.HA.Groups[0].VRID++
	if e := m.Configure(changed, 3); e == nil {
		t.Fatal("same generation changed intent")
	}
	b.mu.Lock()
	b.callback = func(context.Context) { b.mu.Lock(); b.busy = true; b.mu.Unlock() }
	b.mu.Unlock()
	m.Invalidate(3)
	monitorEventually(t, func() bool { return m.Stats().Failures > 0 })
	if s, e := m.Status(context.Background()); e == nil || s.Subsystem.State != "UNKNOWN" {
		t.Fatal("authority changed during IO", s, e)
	}
	if f.opens.Load() < 1 {
		t.Fatal("no FIFO open")
	}
}
func TestBackendStatusDeadlineIncludesLifecycleMutexWait(t *testing.T) {
	h := newHarness(t)
	h.b.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := h.b.Status(ctx); done <- e }()
	select {
	case e := <-done:
		if !errors.Is(e, context.DeadlineExceeded) {
			t.Error(e)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("status blocked behind activation")
	}
	h.b.mu.Unlock()
}
