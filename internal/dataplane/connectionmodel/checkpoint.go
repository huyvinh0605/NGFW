package connectionmodel

import (
	"errors"

	"github.com/kltngfw/ngfw/internal/domain"
)

// Checkpoint is an opaque in-memory oracle snapshot for restart/rollback tests.
// It deliberately exposes no JSON format and is NOT kernel persistence proof.
// Actual backend recovery must preserve matching state and its own identity.
type Checkpoint struct {
	version                    uint16
	config                     Config
	entries                    map[domain.ConntrackIdentity]entry
	active, tokens, last, seen uint64
	ready                      bool
	failure                    string
}

func (m *Model) Checkpoint() Checkpoint {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := Checkpoint{version: 1, config: m.config, entries: make(map[domain.ConntrackIdentity]entry, len(m.entries)), active: m.active, tokens: m.tokens, last: m.last, seen: m.seen, ready: m.ready, failure: m.failure}
	for id, e := range m.entries {
		c.entries[id] = e
	}
	return c
}

// Restore refuses foreign boot/netns state rather than carrying rate credits
// or identities across unrelated kernel lifetimes. It never grants a fresh
// burst just because an observer process restarted.
func Restore(c Checkpoint, boot, namespace string) (*Model, error) {
	if c.version != 1 || boot != c.config.Boot || namespace != c.config.Namespace || c.seen < c.last || len(c.entries) > int(c.config.Capacity) {
		return nil, errors.New("invalid connection checkpoint identity")
	}
	m, err := New(c.config, c.last)
	if err != nil {
		return nil, err
	}
	if c.tokens > c.config.Burst*scale {
		return nil, errors.New("invalid rate credits")
	}
	active := uint64(0)
	for id, e := range c.entries {
		if !m.valid(id) || e.decision.Unknown || e.active != e.decision.Allow {
			return nil, errors.New("invalid checkpoint entry")
		}
		if e.active {
			active++
		}
		m.entries[id] = e
	}
	if active != c.active || !c.ready && len(c.entries) != 0 {
		return nil, errors.New("inconsistent connection gauge")
	}
	m.active, m.tokens, m.last, m.seen = active, c.tokens, c.last, c.seen
	m.ready, m.failure = c.ready, c.failure
	return m, nil
}
