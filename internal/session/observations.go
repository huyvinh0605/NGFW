package session

import (
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type ObservationToken struct {
	Version  uint64
	ID       string
	Identity domain.ConntrackIdentity
	Revision uint64
	Observed time.Time
}

func (s *RuntimeStore) ObservationTokens() []ObservationToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ObservationToken, 0, len(s.byID)+len(s.retiredTelemetry))
	for id, value := range s.byID {
		out = append(out, ObservationToken{ID: id, Identity: value.Identity, Revision: value.Revision, Observed: value.LastObservedAt, Version: value.ObservationVersion})
	}
	for _, value := range s.retiredTelemetry {
		if value.RemoveAfter.IsZero() {
			out = append(out, ObservationToken{Identity: value.Identity, Observed: value.At, Version: value.ObservationVersion})
		}
	}
	return out
}

func (s *RuntimeStore) ObserveRetirement(identity domain.ConntrackIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := makeConntrackKey(identity)
	if v, exists := s.retiredTelemetry[key]; ok && exists && retiredIdentityMatches(v.Identity, identity) && v.RemoveAfter.IsZero() {
		v.At = time.Now().UTC()
		v.ObservationVersion++
		s.retiredTelemetry[key] = v
	}
}

func (s *RuntimeStore) observationCurrentLocked(token ObservationToken) bool {
	if token.ID == "" {
		key, ok := makeConntrackKey(token.Identity)
		value, exists := s.retiredTelemetry[key]
		return ok && exists && value.Identity == token.Identity && value.At.Equal(token.Observed) && value.ObservationVersion == token.Version && value.RemoveAfter.IsZero()
	}
	value := s.byID[token.ID]
	return value != nil && value.Identity == token.Identity && value.Revision == token.Revision && value.LastObservedAt.Equal(token.Observed) && value.ObservationVersion == token.Version
}

func (s *RuntimeStore) ObservationCurrent(token ObservationToken) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.observationCurrentLocked(token)
}

func (s *RuntimeStore) FilterObservationTokens(tokens []ObservationToken) []ObservationToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	missing := tokens[:0]
	for _, token := range tokens {
		if s.observationCurrentLocked(token) {
			missing = append(missing, token)
		}
	}
	return missing
}

// ConfirmMissing is called after an exact kernel probe confirms absence.
func (s *RuntimeStore) ConfirmMissing(token ObservationToken, now time.Time) (domain.RuntimeSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.observationCurrentLocked(token) {
		return domain.RuntimeSession{}, false
	}
	if token.ID == "" {
		s.finishRetirementLocked(token.Identity, now)
		return domain.RuntimeSession{}, false
	}
	value := s.byID[token.ID]
	value.CacheState = domain.CacheInvalidated
	value.KernelCacheVerified = false
	return s.closeLocked(token.ID, value, "verified missing after conntrack resync", now), true
}

func (s *RuntimeStore) MarkObservationUnverified(token ObservationToken, status domain.TrackingStatus, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token.ID == "" || !s.observationCurrentLocked(token) {
		return
	}
	v := s.byID[token.ID]
	if v.Quality.TrackingStatus != status || v.Quality.Reason != reason {
		v.Quality.TrackingStatus, v.Quality.Reason = status, reason
		v.Revision++
		s.revision++
	}
}
