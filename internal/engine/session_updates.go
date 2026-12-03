package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

const sessionUpdateTTL = 10 * time.Second
const sessionWatchLease = 15 * time.Second
const maxSessionWatches = 32
const maxUpdatesPerSession = 16
const maxSessionUpdateBytes = 256 << 10

type sessionUpdateBucket struct {
	stream                                 string
	lastRead                               time.Time
	revision                               uint64
	values                                 map[string]string
	pending                                map[string]string
	pendingAt                              time.Time
	lastFlush                              time.Time
	items                                  []domain.SessionDelta
	next, droppedThrough, expired, evicted uint64
}

// This cache is independent of the durable-in-RAM security/lifecycle feed.
// Only explicitly watched sessions allocate a bucket. There are hard count
// and payload-byte limits in addition to TTL; forwarding never depends on it.
type sessionUpdateStore struct {
	mu      sync.Mutex
	buckets map[string]*sessionUpdateBucket
	bytes   int
}

func newSessionUpdateStore() *sessionUpdateStore {
	return &sessionUpdateStore{buckets: make(map[string]*sessionUpdateBucket)}
}

func boundedUpdateValue(v string) string {
	if len(v) > 128 {
		v = v[:128]
		for !utf8.ValidString(v) {
			v = v[:len(v)-1]
		}
	}
	return v
}

func sessionUpdateValues(s domain.RuntimeSession) map[string]string {
	decision := s.Decision
	if s.CacheState == domain.CacheInvalidated && !s.Revoked {
		decision = ""
	} else if decision == "" {
		decision = s.EffectiveDecision
	}
	v := map[string]string{"state": string(s.State), "connection_type": string(s.ConnectionType), "decision": string(decision), "policy_id": boundedUpdateValue(s.MatchedPolicyID), "cache_state": string(s.CacheState), "revoked": strconv.FormatBool(s.Revoked), "counters_available": "true", "application": "", "inspection_state": "", "inspection_mode": ""}
	for _, field := range s.Quality.MissingFields {
		if strings.HasPrefix(field, "counters") {
			v["counters_available"] = "false"
			return inspectionUpdateValues(s, v)
		}
	}
	v["packets_original"], v["bytes_original"] = strconv.FormatUint(s.PacketsOriginal, 10), strconv.FormatUint(s.BytesOriginal, 10)
	v["packets_reply"], v["bytes_reply"] = strconv.FormatUint(s.PacketsReply, 10), strconv.FormatUint(s.BytesReply, 10)
	return inspectionUpdateValues(s, v)
}

func inspectionUpdateValues(s domain.RuntimeSession, v map[string]string) map[string]string {
	if s.Inspection != nil {
		v["application"] = boundedUpdateValue(s.Inspection.Application.Name)
		v["inspection_state"] = string(s.Inspection.State)
		v["inspection_mode"] = string(s.Inspection.Mode)
	}
	for key, value := range v {
		v[key] = boundedUpdateValue(value)
	}
	return v
}

func updateSize(ev domain.SessionDelta) int {
	encoded, _ := json.Marshal(ev)
	return len(encoded)
}

func (s *sessionUpdateStore) removeFirst(b *sessionUpdateBucket, expired bool) {
	ev := b.items[0]
	s.bytes -= updateSize(ev)
	b.droppedThrough = max(b.droppedThrough, ev.Sequence)
	if expired {
		b.expired++
	} else {
		b.evicted++
	}
	copy(b.items, b.items[1:])
	b.items[len(b.items)-1] = domain.SessionDelta{}
	b.items = b.items[:len(b.items)-1]
}

func (s *sessionUpdateStore) Forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.buckets[id]; b != nil {
		for _, item := range b.items {
			s.bytes -= updateSize(item)
		}
		delete(s.buckets, id)
	}
}

func (s *sessionUpdateStore) pruneLocked(now time.Time) {
	for id, b := range s.buckets {
		if !b.lastRead.Add(sessionWatchLease).After(now) {
			for _, ev := range b.items {
				s.bytes -= updateSize(ev)
			}
			delete(s.buckets, id)
			continue
		}
		for len(b.items) > 0 && !b.items[0].ObservedAt.Add(sessionUpdateTTL).After(now) {
			s.removeFirst(b, true)
		}
		if len(b.pending) > 0 && !b.pendingAt.Add(sessionUpdateTTL).After(now) {
			b.pending = nil
			b.pendingAt = time.Time{}
		}
	}
}

func (s *sessionUpdateStore) flushLocked(b *sessionUpdateBucket, now time.Time) {
	if len(b.pending) == 0 || !b.lastFlush.IsZero() && now.Sub(b.lastFlush) < time.Second {
		return
	}
	b.next++
	ev := domain.SessionDelta{Sequence: b.next, ObservedAt: now, Changes: b.pending}
	b.pending = nil
	b.pendingAt = time.Time{}
	b.lastFlush = now
	if updateSize(ev) > maxSessionUpdateBytes {
		b.evicted++
		b.droppedThrough = b.next
		return
	}
	if !ev.ObservedAt.Add(sessionUpdateTTL).After(now) {
		b.expired++
		b.droppedThrough = b.next
		return
	}
	for len(b.items) >= maxUpdatesPerSession {
		s.removeFirst(b, false)
	}
	for s.bytes+updateSize(ev) > maxSessionUpdateBytes {
		var oldest *sessionUpdateBucket
		for _, candidate := range s.buckets {
			if len(candidate.items) > 0 && (oldest == nil || candidate.items[0].ObservedAt.Before(oldest.items[0].ObservedAt)) {
				oldest = candidate
			}
		}
		if oldest == nil {
			break
		}
		s.removeFirst(oldest, false)
	}
	b.items = append(b.items, ev)
	s.bytes += updateSize(ev)
}

func observeSessionUpdate(b *sessionUpdateBucket, value domain.RuntimeSession, now time.Time) {
	if value.Revision <= b.revision {
		return
	}
	values := sessionUpdateValues(value)
	for key, next := range values {
		if before, ok := b.values[key]; !ok || before != next {
			if b.pending == nil {
				b.pending = make(map[string]string)
				b.pendingAt = now
			}
			b.pending[key] = next
		}
	}
	b.values, b.revision = values, value.Revision
}

func (s *sessionUpdateStore) Observe(value domain.RuntimeSession, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if b := s.buckets[value.SessionID]; b != nil {
		observeSessionUpdate(b, value, now)
		s.flushLocked(b, now)
	}
}

func (s *sessionUpdateStore) Read(value domain.RuntimeSession, after uint64, now time.Time) (domain.SessionUpdatePage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	b := s.buckets[value.SessionID]
	if b == nil {
		if len(s.buckets) >= maxSessionWatches {
			return domain.SessionUpdatePage{}, domain.ErrSessionWatchCapacity
		}
		var seed [12]byte
		_, _ = rand.Read(seed[:])
		b = &sessionUpdateBucket{stream: hex.EncodeToString(seed[:]), lastRead: now, revision: value.Revision, values: sessionUpdateValues(value)}
		s.buckets[value.SessionID] = b
	} else {
		b.lastRead = now
		observeSessionUpdate(b, value, now)
		s.flushLocked(b, now)
	}
	page := domain.SessionUpdatePage{SessionID: value.SessionID, StreamID: b.stream, SnapshotTime: now, Session: value, Items: make([]domain.SessionDelta, 0, len(b.items)), NextSequence: b.next, Gap: after > 0 && after < b.droppedThrough, ExpiredCount: b.expired, EvictedCount: b.evicted, RetentionSeconds: int(sessionUpdateTTL / time.Second)}
	// A reset bucket can have a lower head than the previous browser cursor.
	if after > b.next {
		after = 0
		page.Gap = true
	}
	for _, ev := range b.items {
		if ev.Sequence <= after {
			continue
		}
		copyEvent := ev
		copyEvent.Changes = make(map[string]string, len(ev.Changes))
		for k, v := range ev.Changes {
			copyEvent.Changes[k] = v
		}
		page.Items = append(page.Items, copyEvent)
	}
	return page, nil
}

func (s *sessionUpdateStore) Active(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	ids := make([]string, 0, len(s.buckets))
	for id := range s.buckets {
		ids = append(ids, id)
	}
	return ids
}

func (r *Runtime) sessionUpdateLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer func() {
		r.sessionUpdates.mu.Lock()
		r.sessionUpdates.buckets = make(map[string]*sessionUpdateBucket)
		r.sessionUpdates.bytes = 0
		r.sessionUpdates.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now().UTC()
			for _, id := range r.sessionUpdates.Active(now) {
				if value, ok := r.Store.Get(id); ok {
					r.sessionUpdates.Observe(value, now)
				}
			}
		}
	}
}

func (s *RuntimeServiceAdapter) ReadSessionUpdates(ctx context.Context, id string, after uint64) (domain.SessionUpdatePage, error) {
	if s.Runtime == nil {
		return domain.SessionUpdatePage{}, errors.New("runtime unavailable")
	}
	if err := ctx.Err(); err != nil {
		return domain.SessionUpdatePage{}, err
	}
	value, ok := s.Runtime.Store.Get(id)
	if !ok {
		return domain.SessionUpdatePage{}, session.ErrSessionMissing
	}
	s.Runtime.scheduleCounter(value)
	return s.Runtime.sessionUpdates.Read(value, after, time.Now().UTC())
}
