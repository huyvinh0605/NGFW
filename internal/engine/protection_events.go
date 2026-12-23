package engine

import (
	"encoding/json"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type protectionEventEntry struct {
	value domain.ProtectionEvent
	bytes int
}

// ProtectionEventStore is independent of the legacy ThreatEvent and session
// watch streams. Retention bounds include encoded metadata, not just payloads.
type ProtectionEventStore struct {
	mu                                sync.RWMutex
	streamID                          string
	maxItems, maxBytes, maxEventBytes int
	bytes                             int
	sequence                          uint64
	entries                           []protectionEventEntry
	ids                               map[string]uint64
}

func NewProtectionEventStore(streamID string, maxItems, maxBytes, maxEventBytes int) (*ProtectionEventStore, error) {
	if streamID == "" || len(streamID) > 128 || maxItems < 1 || maxItems > 100000 || maxEventBytes < 1 || maxEventBytes > 128<<10 || maxBytes < maxEventBytes || maxBytes > 64<<20 {
		return nil, domain.ErrProtectionCapacity
	}
	return &ProtectionEventStore{streamID: streamID, maxItems: maxItems, maxBytes: maxBytes, maxEventBytes: maxEventBytes, ids: map[string]uint64{}}, nil
}

func (s *ProtectionEventStore) Append(e domain.ProtectionEvent, now time.Time) (domain.ProtectionEvent, error) {
	if err := domain.ValidateProtectionEvent(e); err != nil {
		return domain.ProtectionEvent{}, err
	}
	if now.IsZero() {
		return domain.ProtectionEvent{}, errors.New("ingestion time is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Dedupe is deliberately retention-bounded; this is an evidence feed and
	// must never be used as an enforcement idempotency registry.
	if seq, ok := s.ids[e.EventID]; ok {
		for _, entry := range s.entries {
			if entry.value.Sequence == seq {
				return entry.value.Clone(), nil
			}
		}
	}
	if s.sequence == math.MaxUint64 {
		return domain.ProtectionEvent{}, domain.ErrProtectionCapacity
	}
	e = e.Clone()
	e.StreamID = s.streamID
	e.Sequence = s.sequence + 1
	e.IngestedAt = now.UTC()
	encoded, err := json.Marshal(e)
	if err != nil {
		return domain.ProtectionEvent{}, err
	}
	if len(encoded) > s.maxEventBytes {
		return domain.ProtectionEvent{}, domain.ErrProtectionCapacity
	}
	for len(s.entries) >= s.maxItems || s.bytes+len(encoded) > s.maxBytes {
		old := s.entries[0]
		s.bytes -= old.bytes
		delete(s.ids, old.value.EventID)
		s.entries[0] = protectionEventEntry{}
		s.entries = s.entries[1:]
	}
	s.sequence = e.Sequence
	s.bytes += len(encoded)
	s.entries = append(s.entries, protectionEventEntry{e, len(encoded)})
	s.ids[e.EventID] = e.Sequence
	return e.Clone(), nil
}

func (s *ProtectionEventStore) Query(q domain.ProtectionEventQuery) (domain.ProtectionEventPage, error) {
	if err := q.Validate(); err != nil {
		return domain.ProtectionEventPage{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := domain.ProtectionEventPage{Items: []domain.ProtectionEvent{}, StreamID: s.streamID, NextSequence: q.After}
	if q.StreamID != "" && q.StreamID != s.streamID {
		p.Reset = true
		q.After = 0
		p.NextSequence = 0
	}
	if q.After > s.sequence {
		return domain.ProtectionEventPage{}, domain.ErrProtectionQuery
	}
	if len(s.entries) > 0 && s.entries[0].value.Sequence > 1 && q.After < s.entries[0].value.Sequence-1 {
		gap := q.After + 1
		p.GapFrom = &gap
	}
	pageBytes := 0
	for _, entry := range s.entries {
		e := entry.value
		if e.Sequence <= q.After {
			continue
		}
		matches := (q.SessionID == "" || q.SessionID == e.SessionID) && (q.Kind == "" || q.Kind == e.Kind)
		if matches && pageBytes+entry.bytes > 512<<10 {
			break
		}
		p.NextSequence = e.Sequence // advance even across excluded records
		if !matches {
			continue
		}
		p.Items = append(p.Items, e.Clone())
		pageBytes += entry.bytes
		if len(p.Items) >= int(q.Limit) {
			break
		}
	}
	return p, nil
}
