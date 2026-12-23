// Package connectionmodel is a bounded reference oracle for connection backend
// conformance tests. It is NOT an installed backend and must never be called
// from the packet path. In particular, Seed requires a backend-provided atomic
// scoped baseline, which the existing multipart conntrack dump cannot provide.
package connectionmodel

import (
	"errors"
	"math"
	"math/bits"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
)

const scale = uint64(1_000_000_000)

type Config struct {
	Boot, Namespace            string
	Mode, Metric, Failure      string
	Capacity                   uint32
	Rate, Burst, ConcurrentMax uint64
}
type Decision struct {
	Allow, New, Over, Unknown bool
	Reason                    string
}
type entry struct {
	decision Decision
	active   bool
}
type State struct {
	Ready        bool
	Active, Keys uint64
	Failure      string
}
type Model struct {
	mu                         sync.Mutex
	config                     Config
	entries                    map[domain.ConntrackIdentity]entry
	active, tokens, last, seen uint64
	ready                      bool
	failure                    string
}

func New(c Config, now uint64) (*Model, error) {
	if c.Boot == "" || c.Namespace == "" || c.Capacity == 0 || c.Capacity > 32768 || c.Mode != "OBSERVE" && c.Mode != "ENFORCE" || c.Failure != "CONTINUE_LEGACY" && c.Failure != "DROP_SCOPE" {
		return nil, errors.New("invalid connection model configuration")
	}
	switch c.Metric {
	case "NEW_CONNECTIONS_PER_SECOND":
		if c.Rate == 0 || c.Rate > scale || c.Burst == 0 || c.Burst > math.MaxUint64/scale || c.ConcurrentMax != 0 {
			return nil, errors.New("invalid connection rate bounds")
		}
	case "CONCURRENT_CONNECTIONS":
		if c.ConcurrentMax == 0 || c.ConcurrentMax > uint64(c.Capacity) || c.Rate != 0 || c.Burst != 0 {
			return nil, errors.New("invalid concurrent bounds")
		}
	default:
		return nil, errors.New("unsupported connection metric")
	}
	return &Model{config: c, entries: make(map[domain.ConntrackIdentity]entry), tokens: c.Burst * scale, last: now, seen: now}, nil
}

func (m *Model) valid(id domain.ConntrackIdentity) bool {
	return id.BootID == m.config.Boot && id.NetworkNS == m.config.Namespace && id.ID != 0 && id.KernelStart != 0 && (id.Family == domain.FamilyIPv4 || id.Family == domain.FamilyIPv6) && id.Original.Valid() && id.Family == id.Original.Family
}

// Seed accepts only a complete externally synchronized baseline, once. It does
// not charge existing connections against a new-connection rate bucket. Failure
// leaves the model unready; no partial baseline can masquerade as zero.
func (m *Model) Seed(ids []domain.ConntrackIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ready || m.failure != "" || len(ids) > int(m.config.Capacity) {
		return errors.New("baseline unavailable or too large")
	}
	next := make(map[domain.ConntrackIdentity]entry, len(ids))
	tuples := map[domain.ConntrackIdentity]bool{}
	kernelIDs := map[domain.ConntrackIdentity]bool{}
	for _, id := range ids {
		if !m.valid(id) {
			return errors.New("weak or foreign baseline identity")
		}
		if _, ok := next[id]; ok {
			continue
		}
		tuple, kernel := id, id
		tuple.ID, tuple.KernelStart = 0, 0
		kernel.Original, kernel.KernelStart = domain.Tuple{}, 0
		if tuples[tuple] || kernelIDs[kernel] {
			return errors.New("ambiguous baseline identity reuse")
		}
		tuples[tuple], kernelIDs[kernel] = true, true
		next[id] = entry{decision: Decision{Allow: true, Reason: "PREEXISTING"}, active: true}
	}
	m.entries = next
	m.active = uint64(len(next))
	m.ready = true
	return nil
}

func (m *Model) unavailable(reason string) Decision {
	return Decision{Allow: m.config.Mode == "OBSERVE" || m.config.Failure == "CONTINUE_LEGACY", Unknown: true, Reason: reason}
}

// Decide serializes duplicate and competing first observations. A denied
// identity remains a tombstone until its exact destroy event, so retransmission
// cannot repeatedly consume rate tokens or be counted as new connections.
func (m *Model) Decide(id domain.ConntrackIdentity, now uint64) (Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now < m.seen {
		m.failure = "CLOCK_REGRESSION"
		return m.unavailable("CLOCK_REGRESSION"), errors.New("monotonic time regressed")
	}
	m.seen = now
	if !m.ready || m.failure != "" {
		return m.unavailable("ACCOUNTING_UNAVAILABLE"), nil
	}
	if !m.valid(id) {
		m.failure = "IDENTITY_UNAVAILABLE"
		return m.unavailable(m.failure), nil
	}
	if old, ok := m.entries[id]; ok {
		d := old.decision
		d.New = false
		return d, nil
	}
	// ID or tuple reuse without a matching destroy is a coverage failure, never
	// permission to overwrite a live slot. Zones deliberately remain in keys.
	for old := range m.entries {
		if old.Zone == id.Zone && old.Family == id.Family && (old.ID == id.ID || old.Original == id.Original) {
			m.failure = "AMBIGUOUS_IDENTITY_REUSE"
			return m.unavailable(m.failure), nil
		}
	}
	if len(m.entries) >= int(m.config.Capacity) {
		m.failure = "KEY_CAPACITY"
		return m.unavailable(m.failure), nil
	}
	over := false
	if m.config.Metric == "CONCURRENT_CONNECTIONS" {
		over = m.active >= m.config.ConcurrentMax
	} else {
		hi, lo := bits.Mul64(now-m.last, m.config.Rate)
		ceiling := m.config.Burst * scale
		if hi != 0 || lo >= ceiling-m.tokens {
			m.tokens = ceiling
		} else {
			m.tokens += lo
		}
		m.last = now
		over = m.tokens < scale
		if !over {
			m.tokens -= scale
		}
	}
	d := Decision{Allow: !over || m.config.Mode == "OBSERVE", New: true, Over: over, Reason: "ADMITTED"}
	if over {
		d.Reason = "LIMIT_EXCEEDED"
	}
	m.entries[id] = entry{decision: d, active: d.Allow}
	if d.Allow {
		m.active++
	}
	return d, nil
}

// Destroy is keyed by full incarnation, not ID/tuple alone. Socket close or a
// guessed TTL must never call it; the kernel lifetime determines slot release.
func (m *Model) Destroy(id domain.ConntrackIdentity) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return false
	}
	delete(m.entries, id)
	if e.active {
		m.active--
	}
	return true
}

// Lost invalidates accounting after a lifecycle-event gap. Later destroy events
// do not restore readiness; recovery requires a new synchronized baseline.
func (m *Model) Lost() { m.mu.Lock(); defer m.mu.Unlock(); m.failure = "LIFECYCLE_GAP" }
func (m *Model) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return State{Ready: m.ready && m.failure == "", Active: m.active, Keys: uint64(len(m.entries)), Failure: m.failure}
}
