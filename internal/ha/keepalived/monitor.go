package keepalived

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const MonitorInterval = 2 * time.Second
const MonitorMaxAge = 5 * time.Second
const monitorMinRefresh = time.Second

type StatusReader interface {
	Status(context.Context) (domain.HAStatus, error)
}
type StatusAuthority struct {
	Generation   ns.Generation
	ConfigDigest string
	InFlight     bool
}
type MonitorOptions struct {
	Backend StatusReader
	Events  EventSource
	Clock   ns.Clock
	// Assembly supplies a current accepted-Running/in-flight snapshot. It is
	// checked both before and after IO, without holding the monitor mutex.
	Authority func(context.Context) (StatusAuthority, error)
}
type MonitorStats struct {
	Generation                                                   ns.Generation
	FIFOState                                                    string
	Refreshes, Failures, Records, Invalid, Overflows, Reconnects uint64
	LastRefresh                                                  time.Time
}
type monitoredGeneration struct {
	generation      ns.Generation
	digest          string
	ha              *domain.VRRPConfig
	ctx             context.Context
	cancel          context.CancelFunc
	scope           map[string]string
	status          domain.HAStatus
	reason          string
	sampleNS        int64
	sequence        uint64
	pending         bool
	connectedBefore bool
	stats           MonitorStats
}
type Monitor struct {
	mu              sync.Mutex
	opts            MonitorOptions
	active          *monitoredGeneration
	wake            chan struct{}
	running, closed bool
	runID           uint64
}

func NewMonitor(o MonitorOptions) (*Monitor, error) {
	if o.Backend == nil || o.Events == nil || o.Clock == nil || o.Authority == nil {
		return nil, haError("CONSTRUCT", ns.ErrValidation)
	}
	return &Monitor{opts: o, wake: make(chan struct{}, 1)}, nil // no IO, timer or goroutine
}
func enabled(a *monitoredGeneration) bool { return a != nil && a.ha != nil && a.ha.Enabled }
func (m *Monitor) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Configure is called for accepted Running intent. It retains only detached HA
// intent + full config digest, cancels the old generation and invalidates cache.
// It never starts the worker or a daemon, including after a browser status poll.
func (m *Monitor) Configure(c domain.Config, g ns.Generation) error {
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	var frozen domain.Config
	if json.Unmarshal(raw, &frozen) != nil || g == 0 || len((config.Validator{}).Validate(frozen)) != 0 {
		return haError("CONFIGURE", ns.ErrValidation)
	}
	digest := state.Digest(raw)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return haError("CONFIGURE", ns.ErrUnavailable)
	}
	if m.active != nil {
		if g < m.active.generation || g == m.active.generation && digest != m.active.digest {
			return haError("CONFIGURE", ns.ErrConflict)
		}
		if g == m.active.generation {
			return nil
		}
		m.active.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &monitoredGeneration{generation: g, digest: digest, ctx: ctx, cancel: cancel, scope: map[string]string{}, sampleNS: -1, pending: true, stats: MonitorStats{Generation: g, FIFOState: "DISABLED"}}
	if haEnabled(frozen) {
		a.ha = frozen.NetworkServices.HA
		a.stats.FIFOState = "UNKNOWN"
		for _, group := range a.ha.Groups {
			a.scope[instanceName(group.ID)] = "INSTANCE"
		}
		for _, group := range a.ha.SyncGroups {
			a.scope[syncName(group.ID)] = "GROUP"
		}
	}
	m.active = a
	m.invalidate(a, "M5_STATUS_PENDING")
	m.notify()
	return nil
}
func unknownStatus(a *monitoredGeneration, reason string) domain.HAStatus {
	out := domain.HAStatus{Subsystem: domain.SubsystemStatus{State: "DISABLED"}, Groups: []domain.VRRPGroupStatus{}}
	if !enabled(a) {
		return out
	}
	out.Subsystem = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: reason}
	for _, g := range a.ha.Groups {
		p := g.Priority
		if p == 0 {
			p = 100
		}
		out.Groups = append(out.Groups, domain.VRRPGroupStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: g.ID, Generation: uint64(a.generation), Stale: true, Reason: reason}, InterfaceID: g.InterfaceID, VRID: g.VRID, Priority: p, Addresses: slices.Clone(g.Addresses), State: "UNKNOWN"})
	}
	return out
}
func (m *Monitor) invalidate(a *monitoredGeneration, reason string) {
	a.status = unknownStatus(a, reason)
	a.reason = reason
	a.sampleNS = -1
}
func cloneStatus(s domain.HAStatus) domain.HAStatus {
	s.Groups = slices.Clone(s.Groups)
	for i := range s.Groups {
		s.Groups[i].Addresses = slices.Clone(s.Groups[i].Addresses)
		if s.Groups[i].LastTransition != nil {
			t := *s.Groups[i].LastTransition
			s.Groups[i].LastTransition = &t
		}
	}
	return s
}

// Status reads memory only. Expiration never keeps an old MASTER/VIP assertion.
func (m *Monitor) Status(ctx context.Context) (domain.HAStatus, error) {
	if e := ctx.Err(); e != nil {
		return domain.HAStatus{}, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.active
	if !enabled(a) {
		return unknownStatus(a, ""), nil
	}
	now := m.opts.Clock.BoottimeNS()
	if m.closed || !m.running {
		return unknownStatus(a, "M5_OBSERVER_STOPPED"), haError("STATUS", ns.ErrUnavailable)
	}
	if a.sampleNS < 0 {
		return cloneStatus(a.status), haError("STATUS", a.reason)
	}
	if now < a.sampleNS || now-a.sampleNS > int64(MonitorMaxAge) {
		return unknownStatus(a, "M5_STATUS_STALE"), haError("STATUS", "M5_STATUS_STALE")
	}
	return cloneStatus(a.status), nil
}
func (m *Monitor) Stats() MonitorStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return MonitorStats{FIFOState: "DISABLED"}
	}
	return m.active.stats
}

// Invalidate is an in-memory wake-up for coordinator publication/finalization.
// The minimum refresh interval also applies to this request.
func (m *Monitor) Invalidate(g ns.Generation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.active; a != nil && a.generation == g && enabled(a) && !m.closed {
		a.pending = true
		a.sequence++
		m.invalidate(a, "M5_STATUS_PENDING")
		m.notify()
	}
}
func (m *Monitor) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if a := m.active; a != nil {
		a.cancel()
		m.invalidate(a, "M5_OBSERVER_STOPPED")
	}
	m.notify()
}
func addCounter(dst *uint64, n uint64) {
	if math.MaxUint64-*dst < n {
		*dst = math.MaxUint64
	} else {
		*dst += n
	}
}

func (m *Monitor) note(a *monitoredGeneration, run uint64, fifo string, b EventBatch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != a || m.runID != run || !m.running || m.closed || a.ctx.Err() != nil {
		return
	}
	changed := a.stats.FIFOState != fifo
	if changed && fifo == "CONNECTED" {
		if a.connectedBefore {
			addCounter(&a.stats.Reconnects, 1)
		}
		a.connectedBefore = true
	}
	a.stats.FIFOState = fifo
	if len(b.Events) > maxBatchEvents {
		b.Events = nil
		b.Overflow = true
	}
	addCounter(&a.stats.Invalid, b.Invalid)
	if b.Overflow {
		addCounter(&a.stats.Overflows, 1)
	}
	for _, event := range b.Events {
		// Native-shaped tokens still require an allowlisted name in this intent.
		id, ok := managedID(event.Name, event.Kind)
		if !ok || id != event.ID || a.scope[event.Name] != event.Kind {
			addCounter(&a.stats.Invalid, 1)
			continue
		}
		addCounter(&a.stats.Records, 1)
	}
	if changed || len(b.Events) > 0 || b.Invalid > 0 || b.Overflow {
		a.sequence++
		a.pending = true
		m.invalidate(a, "M5_STATUS_PENDING")
		m.notify()
	}
}
func waitMonitor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
func (m *Monitor) drain(ctx context.Context, a *monitoredGeneration, run uint64) {
	for ctx.Err() == nil && a.ctx.Err() == nil {
		s, e := m.opts.Events.Open(ctx)
		if e != nil || s == nil {
			m.note(a, run, "UNAVAILABLE", EventBatch{})
			if !waitMonitor(ctx, time.Second) {
				return
			}
			continue
		}
		m.note(a, run, "CONNECTED", EventBatch{})
		for ctx.Err() == nil {
			b, e := s.Read(ctx)
			if e != nil {
				break
			}
			m.note(a, run, "CONNECTED", b)
			// A full pipe or a faulty empty source cannot cause a busy read loop.
			if !waitMonitor(ctx, 50*time.Millisecond) {
				break
			}
		}
		_ = s.Close()
		if ctx.Err() != nil {
			return
		}
		m.note(a, run, "UNAVAILABLE", EventBatch{})
		if !waitMonitor(ctx, time.Second) {
			return
		}
	}
}

func authorityMatches(a *monitoredGeneration, v StatusAuthority, e error) bool {
	return e == nil && !v.InFlight && v.Generation == a.generation && v.ConfigDigest == a.digest
}
func cacheStatusValid(a *monitoredGeneration, s domain.HAStatus, now time.Time) bool {
	if !s.Subsystem.Configured || !s.Subsystem.Reachable || !s.Subsystem.Applied || len(s.Groups) != len(a.ha.Groups) || len(s.Groups) > maxInstances {
		return false
	}
	byID := map[string]domain.VRRPGroupStatus{}
	for _, g := range s.Groups {
		if _, ok := byID[g.ID]; ok {
			return false
		}
		byID[g.ID] = g
	}
	operational := true
	for _, wanted := range a.ha.Groups {
		g, ok := byID[wanted.ID]
		age := now.Sub(g.ObservedAt)
		if !ok || g.Generation != uint64(a.generation) || g.Stale || g.ObservedAt.IsZero() || age < 0 || age > 3*time.Second || g.InterfaceID != wanted.InterfaceID || g.VRID != wanted.VRID || len(g.Addresses) != len(wanted.Addresses) || len(g.Reason) > 128 || len(g.EvidenceSource) > 64 || len(s.Subsystem.ReasonCode) > 128 {
			return false
		}
		addresses, want := slices.Clone(g.Addresses), slices.Clone(wanted.Addresses)
		sort.Strings(addresses)
		sort.Strings(want)
		if !slices.Equal(addresses, want) || g.VIPPresent != (g.State == "MASTER") {
			return false
		}
		switch VRRPState(g.State) {
		case StateMaster, StateBackup:
		case StateFault, StateInit, StateDeleted, StateStop:
			operational = false
		default:
			return false
		}
	}
	return s.Subsystem.Operational == operational && ((operational && s.Subsystem.State == "HEALTHY") || (!operational && s.Subsystem.State == "DEGRADED"))
}
func (m *Monitor) refresh(ctx context.Context, a *monitoredGeneration, run uint64) {
	m.mu.Lock()
	if m.active != a || m.closed || a.ctx.Err() != nil || m.runID != run {
		m.mu.Unlock()
		return
	}
	sequence := a.sequence
	m.mu.Unlock()
	start := m.opts.Clock.BoottimeNS()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	v, e := m.opts.Authority(ctx)
	var result domain.HAStatus
	code := "M5_STATUS_STALE"
	if authorityMatches(a, v, e) {
		result, e = m.opts.Backend.Status(ctx)
		if e == nil {
			v, e = m.opts.Authority(ctx)
			if !authorityMatches(a, v, e) {
				e = haError("STATUS", "M5_STATUS_PENDING")
			}
		}
	} else {
		e = haError("STATUS", "M5_STATUS_PENDING")
	}
	var ae *ns.AdapterError
	if errors.As(e, &ae) && (ae.Code == ns.ErrRecovery || ae.Code == "M5_STATUS_PENDING") {
		code = ae.Code
	}
	now := m.opts.Clock.BoottimeNS()
	valid := e == nil && ctx.Err() == nil && start >= 0 && now >= start && now-start <= int64(3*time.Second) && cacheStatusValid(a, result, m.opts.Clock.Now())
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != a || m.runID != run || m.closed || a.ctx.Err() != nil {
		return
	}
	addCounter(&a.stats.Refreshes, 1)
	a.stats.LastRefresh = m.opts.Clock.Now().UTC()
	if sequence != a.sequence {
		m.invalidate(a, "M5_STATUS_PENDING")
		return
	}
	a.pending = false
	if !valid {
		addCounter(&a.stats.Failures, 1)
		m.invalidate(a, code)
		return
	}
	a.status = cloneStatus(result)
	a.reason = ""
	a.sampleNS = start
}

func (m *Monitor) runGeneration(ctx context.Context, a *monitoredGeneration, run uint64) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	done := make(chan struct{})
	go func() { defer close(done); m.drain(ctx, a, run) }()
	defer func() { cancel(); <-done }()
	last := int64(-1)
	for ctx.Err() == nil {
		m.mu.Lock()
		pending := a.pending
		m.mu.Unlock()
		now := m.opts.Clock.BoottimeNS()
		interval := MonitorInterval
		if pending {
			interval = monitorMinRefresh
		}
		if last < 0 || now >= last && now-last >= int64(interval) {
			m.refresh(ctx, a, run)
			last = m.opts.Clock.BoottimeNS()
			if last < 0 {
				last = 0
			}
			continue
		}
		delay := interval
		if now >= last {
			delay = time.Duration(int64(interval) - (now - last))
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-t.C:
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}
}

// Run owns one FIFO drainer and serial JSON/kernel refreshes. It joins its child
// on cancellation; disabled generations have no timer, FIFO or backend IO.
func (m *Monitor) Run(ctx context.Context) error {
	m.mu.Lock()
	if m.running || m.closed {
		m.mu.Unlock()
		return haError("RUN", ns.ErrConflict)
	}
	m.running = true
	m.runID++
	run := m.runID
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running = false
		if a := m.active; a != nil {
			m.invalidate(a, "M5_OBSERVER_STOPPED")
			if enabled(a) {
				a.stats.FIFOState = "STOPPED"
			}
		}
	}()
	for ctx.Err() == nil {
		m.mu.Lock()
		a, closed := m.active, m.closed
		m.mu.Unlock()
		if closed {
			return nil
		}
		if enabled(a) {
			m.runGeneration(ctx, a, run)
			continue
		}
		select {
		case <-ctx.Done():
		case <-m.wake:
		}
	}
	return ctx.Err()
}
