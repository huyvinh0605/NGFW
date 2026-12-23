package session

import (
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
)

// A retirement fence retains identity only, never the session, counters,
// inspection snapshot or closed-history record. After a complete dump or
// DESTROY confirms disappearance, one ClosedTTL drains delayed updates before
// the fence is released. Capacity exhaustion
// falls back to normal tracking instead of forgetting a flow without a fence.
type retiredTelemetry struct {
	ObservationVersion uint64
	Identity           domain.ConntrackIdentity
	At                 time.Time
	RemoveAfter        time.Time
}

func retiredIdentityMatches(previous, current domain.ConntrackIdentity) bool {
	previousKey, previousOK := makeConntrackKey(previous)
	currentKey, currentOK := makeConntrackKey(current)
	return previousOK && currentOK && previousKey == currentKey &&
		(!current.Original.Valid() || previous.Original == current.Original) &&
		(previous.KernelStart == 0 || current.KernelStart == 0 || previous.KernelStart == current.KernelStart)
}

func (s *RuntimeStore) telemetryRetiredLocked(identity domain.ConntrackIdentity) bool {
	key, ok := makeConntrackKey(identity)
	if !ok {
		return false
	}
	retired, exists := s.retiredTelemetry[key]
	return exists && retiredIdentityMatches(retired.Identity, identity)
}

func (s *RuntimeStore) finishRetirementLocked(identity domain.ConntrackIdentity, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if key, ok := makeConntrackKey(identity); ok && s.telemetryRetiredLocked(identity) {
		retired := s.retiredTelemetry[key]
		if retired.RemoveAfter.IsZero() {
			retired.RemoveAfter = now.Add(s.limits.ClosedTTL)
			s.retiredTelemetry[key] = retired
		}
	}
}

// RetireClosingTelemetry is called only after the engine has positively
// identified eligible INPUT traffic. It removes all active indexes without
// generating a closed snapshot, and suppresses late sparse updates. Sessions
// with kernel guards/revocation retain their normal cleanup lifecycle.
func (s *RuntimeStore) RetireClosingTelemetry(record conntrack.Record, now time.Time) (string, bool) {
	if !IsClosingTCPState(record.TCPState) {
		return "", false
	}
	identity := record.Identity
	if !identity.Original.Valid() {
		identity.Original = record.OriginalTuple
	}
	key, ok := makeConntrackKey(identity)
	if !ok || !identity.Original.Valid() || identity.Original.Protocol != 6 {
		return "", false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.resolveIdentityLocked(identity)
	if current := s.byID[id]; current != nil {
		if current.Revoked || current.Inspection != nil && current.Inspection.Enforcement.Status == domain.EnforcementApplied ||
			!record.ObservedAt.IsZero() && current.LastObservedAt.After(record.ObservedAt) {
			return "", false
		}
		// Keep the strongest identity when a terminal UPDATE omits timestamps.
		identity = current.Identity
	} else if s.byConntrack[key] != "" {
		// A delayed terminal event for an older incarnation must not affect
		// the active owner of a reused conntrack ID.
		return "", true
	}
	limit := min(s.limits.MaxClosed, s.limits.MaxSessions)
	if _, exists := s.retiredTelemetry[key]; !exists && len(s.retiredTelemetry) >= limit {
		return "", false
	}
	if s.retiredTelemetry == nil {
		s.retiredTelemetry = make(map[conntrackKey]retiredTelemetry)
	}
	if previous, exists := s.retiredTelemetry[key]; exists && previous.Identity.KernelStart != 0 && identity.KernelStart != 0 && identity.KernelStart < previous.Identity.KernelStart {
		return "", true
	}
	s.retiredTelemetry[key] = retiredTelemetry{Identity: identity, At: now, ObservationVersion: s.retiredTelemetry[key].ObservationVersion + 1}
	if id != "" {
		s.removeIndexesLocked(id)
		delete(s.byID, id)
		s.stats.Active = uint64(len(s.byID))
		s.revision++
		s.queryRevision++
	}
	return id, true
}
