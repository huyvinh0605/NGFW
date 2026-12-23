package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
)

var (
	ErrRuntimeCapacity  = errors.New("runtime session capacity reached")
	ErrSessionMissing   = domain.ErrRuntimeSessionNotFound
	ErrIdentityMissing  = errors.New("conntrack identity is incomplete")
	ErrAliasAmbiguous   = errors.New("tuple alias resolves to multiple sessions")
	ErrStaleEvent       = errors.New("stale conntrack event")
	ErrStaleDecision    = errors.New("stale policy decision")
	ErrTelemetryRetired = errors.New("terminal session telemetry retired")
)

type RuntimeLimits struct {
	MaxSessions   int
	MaxAliases    int
	MaxClosed     int
	ClosedTTL     time.Duration
	MaxAmbiguity  int
	MaxEventQueue int
}

func DefaultRuntimeLimits() RuntimeLimits {
	return RuntimeLimits{MaxSessions: 50000, MaxAliases: 8, MaxClosed: 5000, ClosedTTL: time.Minute, MaxAmbiguity: 4, MaxEventQueue: 10000}
}

type SessionFilter struct {
	monitor              *monitorFilter
	ExcludeProxyUpstream bool
	SourceIP             string
	DestinationIP        string
	Protocol             uint8
	SourceZone           string
	DestinationZone      string
	State                domain.SessionState
	Decision             domain.Decision
	TupleView            string
	ConnectionType       domain.ConnectionType
}

type Page struct {
	Number, Size int
	Cursor       string
}

type PageResult struct {
	Items         []domain.RuntimeSession `json:"items"`
	Page          int                     `json:"page"`
	PageSize      int                     `json:"page_size"`
	Total         int                     `json:"total"`
	HasMore       bool                    `json:"has_more"`
	StoreRevision uint64                  `json:"store_revision"`
	SnapshotTime  time.Time               `json:"snapshot_time"`
}

type RuntimeStats struct {
	Active, Created, Closed, Invalidated, TrackingDrops, CapacityDrops uint64
	EventDrops, Resyncs                                                uint64
	DumpIncomplete, LastDumpBytes, LastDumpMillis                      uint64
	GetChecks, GetUnavailable, ExpiryBacklog, ExpiryOldestSeconds      uint64
	HistoryEvictions, HistoryExpired                                   uint64
}

type tombstone struct {
	ID       string
	Identity domain.ConntrackIdentity
	At       time.Time
}

type conntrackKey struct {
	BootID    string
	NetworkNS string
	Zone      uint16
	Family    domain.IPFamily
	ID        uint32
}

type RuntimeStore struct {
	queryRevision       uint64
	mu                  sync.RWMutex
	byID                map[string]*activeSession
	byIdentity          map[domain.ConntrackIdentity]string
	byConntrack         map[conntrackKey]string
	byTuple             map[flow.Key]string
	sharedTuples        map[flow.Key]map[string]struct{}
	aliasesBySession    map[string][]flow.Key
	identitiesBySession map[string][]domain.ConntrackIdentity
	conntracksBySession map[string][]conntrackKey
	closed              []domain.RuntimeSession
	tombstones          []tombstone
	expiryRetryAfter    map[string]time.Time
	retiredTelemetry    map[conntrackKey]retiredTelemetry
	inspectionTimers    inspectionSchedule
	limits              RuntimeLimits
	baseHistoryMax      int
	baseHistoryTTL      time.Duration
	revision            uint64
	stats               RuntimeStats
}

func NewRuntimeStore(limits RuntimeLimits) *RuntimeStore {
	defaults := DefaultRuntimeLimits()
	if limits.MaxSessions <= 0 {
		limits.MaxSessions = defaults.MaxSessions
	}
	if limits.MaxAliases <= 0 {
		limits.MaxAliases = defaults.MaxAliases
	}
	if limits.MaxClosed <= 0 {
		limits.MaxClosed = defaults.MaxClosed
	}
	if limits.ClosedTTL <= 0 {
		limits.ClosedTTL = defaults.ClosedTTL
	}
	if limits.MaxAmbiguity <= 0 {
		limits.MaxAmbiguity = defaults.MaxAmbiguity
	}
	if limits.MaxEventQueue <= 0 {
		limits.MaxEventQueue = defaults.MaxEventQueue
	}
	return &RuntimeStore{byID: map[string]*activeSession{}, byIdentity: map[domain.ConntrackIdentity]string{}, byConntrack: map[conntrackKey]string{}, byTuple: map[flow.Key]string{}, sharedTuples: map[flow.Key]map[string]struct{}{}, aliasesBySession: map[string][]flow.Key{}, identitiesBySession: map[string][]domain.ConntrackIdentity{}, conntracksBySession: map[string][]conntrackKey{}, expiryRetryAfter: map[string]time.Time{}, limits: limits, baseHistoryMax: limits.MaxClosed, baseHistoryTTL: limits.ClosedTTL}
}

// HasActiveKernelKey reports whether an active session currently owns the
// nft-visible application-guard key. KernelStart is deliberately excluded:
// nftables cannot encode it in the compound set element. This check prevents a
// delayed close cleanup from deleting a guard that now belongs to a reused
// conntrack ID and identical tuple.
func (s *RuntimeStore) HasActiveKernelKey(identity domain.ConntrackIdentity) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, current := range s.byID {
		if current == nil {
			continue
		}
		candidate := current.Identity
		if candidate.NetworkNS == identity.NetworkNS && candidate.Zone == identity.Zone && candidate.Family == identity.Family && candidate.ID == identity.ID && candidate.Original == identity.Original {
			return true
		}
	}
	return false
}

// The M2 revoked_ctids nft set is keyed by conntrack ID alone. A delayed
// close must not delete an element now owned by a newer revoked session.
func (s *RuntimeStore) HasActiveRevokedConntrackID(id uint32) bool {
	if s == nil || id == 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, current := range s.byID {
		if current.Identity.ID == id && current.Revoked {
			return true
		}
	}
	return false
}

func sessionID(identity domain.ConntrackIdentity) string {
	b := []byte(identity.BootID + "\x00" + identity.NetworkNS + "\x00" + identity.Original.String())
	b = append(b, byte(identity.Zone>>8), byte(identity.Zone), byte(identity.Family), byte(identity.ID>>24), byte(identity.ID>>16), byte(identity.ID>>8), byte(identity.ID))
	for shift := uint(56); ; shift -= 8 {
		b = append(b, byte(identity.KernelStart>>shift))
		if shift == 0 {
			break
		}
	}
	h := sha256.Sum256(b)
	return "sess-" + hex.EncodeToString(h[:16])
}

func (s *RuntimeStore) Apply(record conntrack.Record, now time.Time) (domain.RuntimeSession, bool, error) {
	value, created, _, err := s.ApplyObserved(record, now)
	return value, created, err
}

// ApplyObserved reports whether a session changed in a way that requires
// policy or inspection work. Merely seeing the same flow in a later dump does
// not count as packet activity.
func (s *RuntimeStore) ApplyObserved(record conntrack.Record, now time.Time) (domain.RuntimeSession, bool, bool, error) {
	value, created, change, err := s.applyObservation(record, now, true)
	return value, created, change.Changed, err
}

type ObservationChange struct {
	Changed           bool
	Structural        bool
	PolicyDestination bool
}

// ApplyObservation distinguishes policy/inspection inputs from accounting changes.
// Accounting-only results carry the scalar fields needed for dispatch.
func (s *RuntimeStore) ApplyObservation(record conntrack.Record, now time.Time) (domain.RuntimeSession, bool, ObservationChange, error) {
	return s.applyObservation(record, now, false)
}

func (s *RuntimeStore) applyObservation(record conntrack.Record, now time.Time, full bool) (domain.RuntimeSession, bool, ObservationChange, error) {
	// UPDATE messages can legitimately omit the original tuple when the
	// kernel only reports counters/timeout changes. The identity still carries
	// the canonical tuple when available; use it without erasing fields already
	// held by the live session.
	if !record.OriginalTuple.Valid() && record.Identity.Original.Valid() {
		record.OriginalTuple = record.Identity.Original
	}
	if !record.OriginalTuple.Valid() {
		return domain.RuntimeSession{}, false, ObservationChange{}, ErrIdentityMissing
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	identity := record.Identity
	identity.Original = record.OriginalTuple
	record.Identity = identity
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.telemetryRetiredLocked(identity) {
		return domain.RuntimeSession{}, false, ObservationChange{}, ErrTelemetryRetired
	}
	if id := s.resolveIdentityLocked(identity); id != "" {
		if existing := s.byID[id]; existing != nil {
			s.rememberIdentityLocked(id, identity)
			change := s.mergeLocked(existing, record, now)
			return observationView(existing, full || change.Structural), false, change, nil
		}
	}
	for _, tombstone := range s.tombstones {
		if tombstoneIdentityMatches(tombstone.Identity, identity) {
			return domain.RuntimeSession{}, false, ObservationChange{}, ErrStaleEvent
		}
	}
	key := flow.Key{Scope: flow.Scope{NetworkNamespace: identity.NetworkNS, ConntrackZone: identity.Zone}, Tuple: record.OriginalTuple}
	if id, status := s.resolveTupleLocked(key); status == "ok" {
		if existing := s.byID[id]; existing != nil {
			// A reused tuple may denote a different kernel incarnation. Never
			// coalesce two known, conflicting IDs or start timestamps.
			if (identity.ID == 0 || existing.Identity.ID == 0 || identity.ID == existing.Identity.ID) &&
				(identity.KernelStart == 0 || existing.Identity.KernelStart == 0 || identity.KernelStart == existing.Identity.KernelStart) {
				s.rememberIdentityLocked(id, identity)
				change := s.mergeLocked(existing, record, now)
				return observationView(existing, full || change.Structural), false, change, nil
			}
		}
	}
	if len(s.byID) >= s.limits.MaxSessions {
		s.stats.TrackingDrops++
		s.stats.CapacityDrops++
		return domain.RuntimeSession{}, false, ObservationChange{}, ErrRuntimeCapacity
	}
	id := sessionID(identity)
	if _, exists := s.byID[id]; exists { // partial identity collision; never overwrite.
		id += "-" + hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	createdFromKernel := record.Presence.Timestamp && !record.KernelStart.IsZero()
	created := record.KernelStart
	if !createdFromKernel {
		created = now
	}
	state := stateFor(record)
	sess := &activeSession{SessionID: id, Identity: identity, IPFamily: record.OriginalTuple.Family, Protocol: record.OriginalTuple.Protocol, State: state, CreatedAt: created, LastSeen: now, LastObservedAt: now, CacheState: domain.CacheNotEvaluated, Revision: 1, Quality: domain.SessionQuality{TrackingStatus: domain.TrackingComplete, IdentityConfidence: domain.IdentityComplete}}
	sampleAt := observationTime(record, now)
	originalCounters, replyCounters := counterPresence(record.Presence)
	if originalCounters {
		sess.Quality.CountersOriginalObservedAt = &sampleAt
		sess.PacketsOriginal, sess.BytesOriginal = record.PacketsOriginal, record.BytesOriginal
	}
	if replyCounters {
		sess.Quality.CountersReplyObservedAt = &sampleAt
		sess.PacketsReply, sess.BytesReply = record.PacketsReply, record.BytesReply
	}
	if !createdFromKernel {
		sess.Quality.IdentityConfidence = domain.IdentityPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "kernel_start")
	}
	if !record.Presence.ID || identity.ID == 0 {
		sess.Quality.IdentityConfidence = domain.IdentityPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "conntrack_id")
	}
	if !record.Presence.ReplyTuple {
		sess.Quality.TrackingStatus = domain.TrackingPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "reply_tuple")
	}
	if !originalCounters || !replyCounters {
		sess.Quality.TrackingStatus = domain.TrackingPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "counters")
		if !originalCounters {
			sess.Quality.MissingFields = append(sess.Quality.MissingFields, "counters_original")
		}
		if !replyCounters {
			sess.Quality.MissingFields = append(sess.Quality.MissingFields, "counters_reply")
		}
	}
	if !record.Presence.Timeout {
		sess.Quality.TrackingStatus = domain.TrackingPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "timeout")
	}
	if !record.Presence.Mark {
		sess.Quality.TrackingStatus = domain.TrackingPartial
		sess.Quality.MissingFields = append(sess.Quality.MissingFields, "mark")
	}
	if record.Presence.ReplyTuple && record.ReplyTuple != nil {
		v := *record.ReplyTuple
		sess.ReplyTuple = &v
	}
	if record.Presence.Timeout {
		expiry := sampleAt.Add(record.Timeout)
		sess.ExpiresAt = &expiry
	}
	if record.Presence.Mark {
		sess.KernelEpoch = uint16(record.Mark >> 20)
		sess.KernelMark = record.Mark
		if record.Mark != 0 {
			sess.KernelCacheVerified = false
		}
	}
	sess.ProxyUpstream = record.ProxyUpstream
	s.byID[id] = sess
	s.rememberIdentityLocked(id, identity)
	s.indexLocked(sess)
	s.stats.Created++
	s.stats.Active = uint64(len(s.byID))
	s.revision++
	s.queryRevision++
	return materializeSession(sess), true, ObservationChange{Changed: true, Structural: true}, nil
}

func tombstoneIdentityMatches(previous, current domain.ConntrackIdentity) bool {
	if previous.BootID != "" && current.BootID != "" && previous.BootID != current.BootID {
		return false
	}
	if previous.NetworkNS != "" && current.NetworkNS != "" && previous.NetworkNS != current.NetworkNS {
		return false
	}
	if previous.Zone != current.Zone || previous.Family != current.Family || previous.ID != current.ID || previous.Original != current.Original {
		return false
	}
	return previous.KernelStart == 0 || current.KernelStart == 0 || previous.KernelStart == current.KernelStart
}

// IsClosingTCPState reports the kernel states represented as CLOSING in Sessions.
func IsClosingTCPState(state string) bool {
	switch strings.ToUpper(state) {
	case "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE":
		return true
	default:
		return false
	}
}

func stateFor(r conntrack.Record) domain.SessionState {
	if IsClosingTCPState(r.TCPState) {
		return domain.SessionClosing
	}
	if strings.EqualFold(r.TCPState, "ESTABLISHED") || r.SeenReply {
		return domain.SessionEstablished
	}
	return domain.SessionNew
}

func makeNAT(original domain.Tuple, reply *domain.Tuple) domain.NATInfo {
	n := domain.NATInfo{}
	o := original
	n.OriginalTuple = &o
	if reply == nil {
		return n
	}
	r := *reply
	n.ReplyTuple = &r
	t := reply.Reverse()
	n.TranslatedTuple = &t
	n.PreNATSource, n.PreNATDestination = original.SrcIP.String(), original.DstIP.String()
	n.PostNATSource, n.PostNATDestination = t.SrcIP.String(), t.DstIP.String()
	n.SNAT = original.SrcIP != t.SrcIP || original.SrcPort != t.SrcPort
	n.DNAT = original.DstIP != t.DstIP || original.DstPort != t.DstPort
	if n.SNAT {
		n.SourceTranslationMethod = "UNKNOWN"
	}
	return n
}

func observationTime(r conntrack.Record, fallback time.Time) time.Time {
	if r.ObservedAt.IsZero() {
		return fallback
	}
	return r.ObservedAt.UTC()
}

func (s *RuntimeStore) mergeLocked(existing *activeSession, r conntrack.Record, now time.Time) ObservationChange {
	changed, policyDestination := false, false
	sampleAt := observationTime(r, now)
	oldMissing := len(existing.Quality.MissingFields)
	oldTracking := existing.Quality.TrackingStatus
	oldConfidence := existing.Quality.IdentityConfidence
	if existing.Identity.KernelStart == 0 && r.Identity.KernelStart != 0 && r.Presence.Timestamp {
		existing.Identity.KernelStart = r.Identity.KernelStart
		existing.Quality.IdentityConfidence = domain.IdentityComplete
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "kernel_start")
		changed = true
	}
	if existing.Identity.ID == 0 && r.Identity.ID != 0 && r.Presence.ID {
		existing.Identity.ID = r.Identity.ID
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "conntrack_id")
		if existing.Quality.IdentityConfidence == domain.IdentityPartial && len(existing.Quality.MissingFields) == 0 {
			existing.Quality.IdentityConfidence = domain.IdentityComplete
		}
		changed = true
	}
	if changed {
		s.syncInspectionScheduleLocked(existing, now)
	}
	if r.Presence.ReplyTuple && r.ReplyTuple != nil {
		v := *r.ReplyTuple
		if existing.ReplyTuple == nil || *existing.ReplyTuple != v {
			if existing.ReplyTuple == nil {
				policyDestination = v.SrcIP != existing.Identity.Original.DstIP || v.SrcPort != existing.Identity.Original.DstPort
			} else {
				policyDestination = v.SrcIP != existing.ReplyTuple.SrcIP || v.SrcPort != existing.ReplyTuple.SrcPort
			}
			existing.ReplyTuple = &v
			s.reindexLocked(existing)
			changed = true
		}
		if len(existing.Quality.MissingFields) > 0 {
			existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "reply_tuple")
		}
	}
	structural := changed
	originalCounters, replyCounters := counterPresence(r.Presence)
	if originalCounters && (existing.Quality.CountersOriginalObservedAt == nil || !sampleAt.Before(*existing.Quality.CountersOriginalObservedAt)) && r.PacketsOriginal >= existing.PacketsOriginal && r.BytesOriginal >= existing.BytesOriginal {
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "counters_original")
		existing.Quality.CountersOriginalObservedAt = &sampleAt
		if r.PacketsOriginal != existing.PacketsOriginal || r.BytesOriginal != existing.BytesOriginal {
			existing.LastSeen = now
			changed = true
		}
		existing.PacketsOriginal, existing.BytesOriginal = r.PacketsOriginal, r.BytesOriginal
	}
	if replyCounters && (existing.Quality.CountersReplyObservedAt == nil || !sampleAt.Before(*existing.Quality.CountersReplyObservedAt)) && r.PacketsReply >= existing.PacketsReply && r.BytesReply >= existing.BytesReply {
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "counters_reply")
		existing.Quality.CountersReplyObservedAt = &sampleAt
		if r.PacketsReply != existing.PacketsReply || r.BytesReply != existing.BytesReply {
			existing.LastSeen = now
			changed = true
		}
		existing.PacketsReply, existing.BytesReply = r.PacketsReply, r.BytesReply
	}
	if !hasMissing(existing.Quality.MissingFields, "counters_original") && !hasMissing(existing.Quality.MissingFields, "counters_reply") {
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "counters")
	}
	if r.Presence.Timeout {
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "timeout")
		expiry := sampleAt.Add(r.Timeout)
		existing.ExpiresAt = &expiry
	}
	if r.TCPState != "" {
		if state := stateFor(r); state != existing.State {
			structural = true
			existing.State = state
			existing.LastSeen = now
			changed = true
		}
	}
	if r.SeenReply && existing.State == domain.SessionNew {
		structural = true
		existing.State = domain.SessionEstablished
		existing.LastSeen = now
		changed = true
	}
	existing.LastObservedAt = now
	existing.ObservationVersion++
	// Sparse netlink updates may omit labels; retain positive provenance for
	// this conntrack incarnation, including its CLOSING state.
	if r.ProxyUpstream && !existing.ProxyUpstream {
		existing.ProxyUpstream = true
		structural = true
		changed = true
	}
	if r.Presence.Mark {
		if existing.KernelMark != r.Mark {
			structural = true
			existing.KernelMark = r.Mark
			existing.KernelEpoch = uint16(r.Mark >> 20)
			existing.KernelCacheVerified = false
			changed = true
		}
		existing.Quality.MissingFields = removeMissing(existing.Quality.MissingFields, "mark")
	}
	if len(existing.Quality.MissingFields) == 0 {
		existing.Quality.TrackingStatus = domain.TrackingComplete
	}
	if len(existing.Quality.MissingFields) != oldMissing || existing.Quality.TrackingStatus != oldTracking ||
		existing.Quality.IdentityConfidence != oldConfidence {
		changed = true
	}
	delete(s.expiryRetryAfter, existing.SessionID)
	s.rememberIdentityLocked(existing.SessionID, r.Identity)
	if changed {
		existing.Revision++
		s.revision++
		if structural {
			s.queryRevision++
		}
	}
	return ObservationChange{Changed: changed, Structural: structural, PolicyDestination: policyDestination}
}

func removeMissing(values []string, target string) []string {
	filtered := values[:0]
	for _, value := range values {
		if value != target {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func counterPresence(p conntrack.Presence) (original, reply bool) {
	if p.CountersOriginal || p.CountersReply {
		return p.CountersOriginal, p.CountersReply
	}
	return p.Counters, p.Counters
}

func hasMissing(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func maxUint64(a, b uint64) uint64 {
	if b > a {
		return b
	}
	return a
}

func (s *RuntimeStore) indexLocked(v *activeSession) {
	s.removeTupleIndexesLocked(v.SessionID)
	scope := flow.Scope{NetworkNamespace: v.Identity.NetworkNS, ConntrackZone: v.Identity.Zone}
	aliases := flow.Aliases(scope, v.Identity.Original, v.ReplyTuple, translatedTuple(v.ReplyTuple))
	if len(aliases) > s.limits.MaxAliases {
		aliases = aliases[:s.limits.MaxAliases]
		v.Quality.TrackingStatus = domain.TrackingPartial
		v.Quality.Reason = "alias limit"
	}
	for _, alias := range aliases {
		// Most aliases have just one owner. Allocate a set only on collision.
		if owner, ok := s.byTuple[alias]; !ok {
			s.byTuple[alias] = v.SessionID
		} else if owner != v.SessionID {
			if owner != "" {
				s.sharedTuples[alias] = map[string]struct{}{owner: {}}
				s.byTuple[alias] = ""
			}
			s.sharedTuples[alias][v.SessionID] = struct{}{}
		}
	}
	s.aliasesBySession[v.SessionID] = aliases
}

func (s *RuntimeStore) reindexLocked(v *activeSession) {
	s.indexLocked(v)
	s.revision++
	s.queryRevision++
}

func (s *RuntimeStore) removeIndexesLocked(id string) {
	s.inspectionTimers.remove(id)
	delete(s.expiryRetryAfter, id)
	s.removeTupleIndexesLocked(id)
	for _, identity := range s.identitiesBySession[id] {
		if current, ok := s.byIdentity[identity]; ok && current == id {
			delete(s.byIdentity, identity)
		}
	}
	delete(s.identitiesBySession, id)
	for _, key := range s.conntracksBySession[id] {
		if current, ok := s.byConntrack[key]; ok && current == id {
			delete(s.byConntrack, key)
		}
	}
	delete(s.conntracksBySession, id)
}

func makeConntrackKey(identity domain.ConntrackIdentity) (conntrackKey, bool) {
	if identity.ID == 0 {
		return conntrackKey{}, false
	}
	return conntrackKey{BootID: identity.BootID, NetworkNS: identity.NetworkNS, Zone: identity.Zone, Family: identity.Family, ID: identity.ID}, true
}

func (s *RuntimeStore) rememberIdentityLocked(id string, identity domain.ConntrackIdentity) {
	if id == "" {
		return
	}
	if current, ok := s.byIdentity[identity]; !ok || current != id {
		s.byIdentity[identity] = id
		known := false
		for _, value := range s.identitiesBySession[id] {
			if value == identity {
				known = true
				break
			}
		}
		if !known {
			s.identitiesBySession[id] = append(s.identitiesBySession[id], identity)
			limit := s.limits.MaxAliases
			if limit <= 0 {
				limit = DefaultRuntimeLimits().MaxAliases
			}
			for len(s.identitiesBySession[id]) > limit {
				oldest := s.identitiesBySession[id][0]
				s.identitiesBySession[id] = s.identitiesBySession[id][1:]
				if current, exists := s.byIdentity[oldest]; exists && current == id {
					delete(s.byIdentity, oldest)
				}
			}
		}
	}
	if key, ok := makeConntrackKey(identity); ok {
		if current, exists := s.byConntrack[key]; !exists || current == id {
			s.byConntrack[key] = id
			known := false
			for _, value := range s.conntracksBySession[id] {
				if value == key {
					known = true
					break
				}
			}
			if !known {
				s.conntracksBySession[id] = append(s.conntracksBySession[id], key)
				limit := s.limits.MaxAliases
				if limit <= 0 {
					limit = DefaultRuntimeLimits().MaxAliases
				}
				for len(s.conntracksBySession[id]) > limit {
					oldest := s.conntracksBySession[id][0]
					s.conntracksBySession[id] = s.conntracksBySession[id][1:]
					if current, exists := s.byConntrack[oldest]; exists && current == id {
						delete(s.byConntrack, oldest)
					}
				}
			}
		}
	}
}

func (s *RuntimeStore) resolveIdentityLocked(identity domain.ConntrackIdentity) string {
	if id := s.byIdentity[identity]; id != "" {
		return id
	}
	if key, ok := makeConntrackKey(identity); ok {
		if id := s.byConntrack[key]; id != "" {
			if current := s.byID[id]; current != nil {
				if identity.Original.Valid() && current.Identity.Original != identity.Original {
					return ""
				}
				if identity.KernelStart != 0 && current.Identity.KernelStart != 0 && identity.KernelStart != current.Identity.KernelStart {
					return ""
				}
				return id
			}
		}
	}
	if identity.Original.Valid() {
		key := flow.Key{Scope: flow.Scope{NetworkNamespace: identity.NetworkNS, ConntrackZone: identity.Zone}, Tuple: identity.Original}
		if id, status := s.resolveTupleLocked(key); status == "ok" {
			if current := s.byID[id]; current != nil {
				if identity.BootID != "" && current.Identity.BootID != "" && identity.BootID != current.Identity.BootID {
					return ""
				}
				if identity.NetworkNS != "" && current.Identity.NetworkNS != "" && identity.NetworkNS != current.Identity.NetworkNS {
					return ""
				}
				if identity.ID != 0 && current.Identity.ID != 0 && identity.ID != current.Identity.ID {
					return ""
				}
				if identity.KernelStart != 0 && current.Identity.KernelStart != 0 && identity.KernelStart != current.Identity.KernelStart {
					return ""
				}
				return id
			}
		}
	}
	return ""
}

func (s *RuntimeStore) removeTupleIndexesLocked(id string) {
	for _, alias := range s.aliasesBySession[id] {
		if ids := s.sharedTuples[alias]; ids != nil {
			delete(ids, id)
			if len(ids) == 1 {
				for remaining := range ids {
					s.byTuple[alias] = remaining
				}
				delete(s.sharedTuples, alias)
			}
		} else if s.byTuple[alias] == id {
			delete(s.byTuple, alias)
		}
	}
	delete(s.aliasesBySession, id)
}

func (s *RuntimeStore) resolveTupleLocked(k flow.Key) (string, string) {
	id, ok := s.byTuple[k]
	if !ok {
		return "", "missing"
	}
	if id == "" {
		return "", "ambiguous"
	}
	return id, "ok"
}

func (s *RuntimeStore) Resolve(tuple flow.Key) (domain.RuntimeSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, status := s.resolveTupleLocked(tuple)
	if status == "ambiguous" {
		return domain.RuntimeSession{}, ErrAliasAmbiguous
	}
	if status != "ok" {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	v := s.byID[id]
	if v == nil {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	return materializeSession(v), nil
}

// ResolveIdentity uses existing scoped identity indexes instead of an alias
// that can temporarily contain both old and new incarnations of a TCP tuple.
func (s *RuntimeStore) ResolveIdentity(identity domain.ConntrackIdentity) (domain.RuntimeSession, error) {
	if !identity.Original.Valid() || identity.ID == 0 && identity.KernelStart == 0 {
		return domain.RuntimeSession{}, ErrIdentityMissing
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	id := s.resolveIdentityLocked(identity)
	value := s.byID[id]
	if value == nil || identity.ID != 0 && value.Identity.ID != identity.ID {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	return materializeSession(value), nil
}

func (s *RuntimeStore) Get(id string) (domain.RuntimeSession, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, false
	}
	return materializeSession(v), true
}

func (s *RuntimeStore) Close(identity domain.ConntrackIdentity, reason string, now time.Time) (domain.RuntimeSession, bool) {
	return s.closeObserved(identity, reason, now, nil)
}

func (s *RuntimeStore) CloseFromDestroy(record conntrack.Record, now time.Time) (domain.RuntimeSession, bool) {
	return s.closeObserved(domain.ConntrackIdentity(record.Identity), "conntrack destroy", now, &record)
}

func (s *RuntimeStore) closeObserved(identity domain.ConntrackIdentity, reason string, now time.Time, final *conntrack.Record) (domain.RuntimeSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finishRetirementLocked(identity, now)
	id := s.resolveIdentityLocked(identity)
	if id == "" {
		if identity.ID != 0 {
			return domain.RuntimeSession{}, false
		}
		if identity.Original.Valid() {
			for _, tombstone := range s.tombstones {
				if tombstoneIdentityMatches(tombstone.Identity, identity) {
					return domain.RuntimeSession{}, false
				}
			}
		}
		key := flow.Key{Scope: flow.Scope{NetworkNamespace: identity.NetworkNS, ConntrackZone: identity.Zone}, Tuple: identity.Original}
		var status string
		id, status = s.resolveTupleLocked(key)
		if status != "ok" {
			return domain.RuntimeSession{}, false
		}
	}
	if id == "" {
		return domain.RuntimeSession{}, false
	}
	v := s.byID[id]
	if v == nil {
		delete(s.byIdentity, identity)
		return domain.RuntimeSession{}, false
	}
	if identity.KernelStart != 0 && v.Identity.KernelStart != 0 && identity.KernelStart != v.Identity.KernelStart {
		return domain.RuntimeSession{}, false
	}
	if identity.ID != 0 && v.Identity.ID != 0 && identity.ID != v.Identity.ID {
		return domain.RuntimeSession{}, false
	}
	if identity.BootID != "" && v.Identity.BootID != "" && identity.BootID != v.Identity.BootID {
		return domain.RuntimeSession{}, false
	}
	if identity.NetworkNS != "" && v.Identity.NetworkNS != "" && identity.NetworkNS != v.Identity.NetworkNS {
		return domain.RuntimeSession{}, false
	}
	if identity.Original.Valid() && v.Identity.Original != identity.Original {
		return domain.RuntimeSession{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	// Delayed sparse DESTROY notifications may outlive a conntrack ID.
	// A retained tombstone for another incarnation makes the event ambiguous.
	if final != nil && (identity.KernelStart == 0 || identity.ID == 0) {
		for _, prior := range s.tombstones {
			if prior.ID != id && prior.Identity.KernelStart != v.Identity.KernelStart &&
				tombstoneIdentityMatches(prior.Identity, identity) {
				return domain.RuntimeSession{}, false
			}
		}
	}
	if final != nil && final.Presence.ID && identity.ID != 0 && identity == v.Identity {
		record := conntrack.Record{
			Presence:        conntrack.Presence{Counters: final.Presence.Counters, CountersOriginal: final.Presence.CountersOriginal, CountersReply: final.Presence.CountersReply},
			PacketsOriginal: final.PacketsOriginal, BytesOriginal: final.BytesOriginal,
			PacketsReply: final.PacketsReply, BytesReply: final.BytesReply,
		}
		s.mergeLocked(v, record, now)
	}
	return s.closeLocked(id, v, reason, now), true
}

// closeLocked is shared by an exact DESTROY and a verified expiry. Callers
// must hold the store mutex and prove that this is still the same incarnation.
func (s *RuntimeStore) closeLocked(id string, v *activeSession, reason string, now time.Time) domain.RuntimeSession {
	v.State = domain.SessionClosed
	v.ClosedAt = &now
	v.Revision++
	if reason != "" {
		v.Quality.Reason = reason
	}
	closed := materializeSession(v)
	s.appendClosedLocked(closed, tombstone{ID: id, Identity: v.Identity, At: now})
	s.removeIndexesLocked(id)
	delete(s.byID, id)
	s.stats.Closed++
	s.stats.Active = uint64(len(s.byID))
	s.revision++
	s.queryRevision++
	return closed
}

func (s *RuntimeStore) Delete(id string, reason string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return ErrSessionMissing
	}
	v.State = domain.SessionClosed
	if now.IsZero() {
		now = time.Now().UTC()
	}
	closedAt := now.UTC()
	v.ClosedAt = &closedAt
	v.Quality.Reason = reason
	closed := materializeSession(v)
	s.appendClosedLocked(closed, tombstone{ID: id, Identity: v.Identity, At: closedAt})
	s.removeIndexesLocked(id)
	delete(s.byID, id)
	s.stats.Closed++
	s.stats.Active = uint64(len(s.byID))
	s.revision++
	s.queryRevision++
	return nil
}

// ForgetTelemetry releases an excluded local flow without retaining history or
// a tombstone. Guarded/revoked sessions keep their normal cleanup lifecycle.
func (s *RuntimeStore) ForgetTelemetry(identity domain.ConntrackIdentity) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.resolveIdentityLocked(identity)
	if id == "" {
		return true
	}
	v := s.byID[id]
	if v == nil || v.Revoked || v.Identity.Original != identity.Original ||
		identity.KernelStart != 0 && v.Identity.KernelStart != 0 && identity.KernelStart != v.Identity.KernelStart {
		return false
	}
	if v.Inspection != nil && v.Inspection.Enforcement.Status == domain.EnforcementApplied {
		return false
	}
	s.removeIndexesLocked(id)
	delete(s.byID, id)
	s.stats.Active = uint64(len(s.byID))
	s.revision++
	s.queryRevision++
	return true
}

func (s *RuntimeStore) Invalidate(id string, generation uint64, reason string, now time.Time) (domain.RuntimeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	now = now.UTC()
	v.CacheState = domain.CacheInvalidated
	v.KernelCacheVerified = false
	v.MatchedPolicyID = ""
	guardApplied := v.Inspection != nil && v.Inspection.Enforcement.Mechanism == domain.EnforcementNFTSessionGuard && v.Inspection.Enforcement.Status == domain.EnforcementApplied && v.Inspection.Enforcement.RequestedAction == domain.DecisionDrop
	if v.Revoked || guardApplied {
		v.Decision = domain.DecisionDrop
		v.EffectiveDecision = domain.DecisionDrop
	} else {
		v.Decision = ""
		v.EffectiveDecision = ""
		v.DecisionReason = ""
	}
	v.InvalidatedAt = &now
	v.InvalidationReason = reason
	v.PolicyGeneration = generation
	s.syncInspectionScheduleLocked(v, now)
	v.DecisionGeneration++
	v.Revision++
	s.stats.Invalidated++
	s.revision++
	s.queryRevision++
	return materializeSession(v), nil
}

func (s *RuntimeStore) SetDecision(id string, generation uint64, action domain.Decision, policyID, reason string) (domain.RuntimeSession, error) {
	return s.setDecision(id, 0, generation, action, policyID, reason)
}

// SetDecisionIfCurrent publishes an evaluator result only if the session has
// not changed since the evaluator took its snapshot. This prevents a slow
// policy evaluation from overwriting an invalidation, revoke, or destroy.
func (s *RuntimeStore) SetDecisionIfCurrent(id string, expectedRevision, generation uint64, action domain.Decision, policyID, reason string) (domain.RuntimeSession, error) {
	return s.setDecision(id, expectedRevision, generation, action, policyID, reason)
}

// MarkEvaluationUnavailable records why the M2 forward-policy evaluator cannot
// make an authoritative decision for a tracked conntrack entry. In particular,
// local INPUT/OUTPUT traffic is visible in conntrack but never traverses the
// nftables forward chain, so assigning its default forward verdict would be
// false telemetry.
func (s *RuntimeStore) MarkEvaluationUnavailable(id string, generation uint64, reason string) (domain.RuntimeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	if v.CacheState == domain.CacheNotEvaluated && v.PolicyGeneration == generation && v.Decision == "" && v.EffectiveDecision == "" && v.DecisionReason == reason {
		return materializeSession(v), nil
	}
	v.MatchedPolicyID = ""
	v.PolicyGeneration = generation
	v.DecisionGeneration++
	v.Decision = ""
	v.EffectiveDecision = ""
	v.DecisionReason = reason
	v.CacheState = domain.CacheNotEvaluated
	s.syncInspectionScheduleLocked(v, time.Now())
	v.KernelCacheVerified = false
	v.InvalidatedAt = nil
	v.InvalidationReason = ""
	v.Revision++
	s.revision++
	s.queryRevision++
	return materializeSession(v), nil
}

func (s *RuntimeStore) setDecision(id string, expectedRevision, generation uint64, action domain.Decision, policyID, reason string) (domain.RuntimeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	if (expectedRevision != 0 && v.Revision != expectedRevision) || v.Revoked || v.PolicyGeneration > generation {
		return domain.RuntimeSession{}, ErrStaleDecision
	}
	v.MatchedPolicyID = policyID
	v.PolicyGeneration = generation
	v.DecisionGeneration++
	v.Decision = action
	guardApplied := v.Inspection != nil && v.Inspection.Enforcement.Mechanism == domain.EnforcementNFTSessionGuard && v.Inspection.Enforcement.Status == domain.EnforcementApplied && v.Inspection.Enforcement.RequestedAction == domain.DecisionDrop
	if v.Revoked || guardApplied {
		v.EffectiveDecision = domain.DecisionDrop
	} else {
		v.EffectiveDecision = action
	}
	v.DecisionReason = reason
	v.CacheState = domain.CacheCached
	s.syncInspectionScheduleLocked(v, time.Now())
	v.InvalidatedAt = nil
	v.InvalidationReason = ""
	v.Revision++
	s.revision++
	s.queryRevision++
	return materializeSession(v), nil
}

func (s *RuntimeStore) MarkRevoked(id string, generation uint64, reason string) (domain.RuntimeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	v.Revoked = true
	s.inspectionTimers.remove(id)
	v.CacheState = domain.CacheInvalidated
	v.KernelCacheVerified = false
	v.PolicyGeneration = generation
	v.InvalidationReason = reason
	v.InvalidatedAt = ptrTime(time.Now().UTC())
	v.Decision = domain.DecisionDrop
	v.EffectiveDecision = domain.DecisionDrop
	v.DecisionReason = reason
	v.DecisionGeneration++
	v.Revision++
	s.stats.Invalidated++
	s.revision++
	s.queryRevision++
	return materializeSession(v), nil
}

func ptrTime(value time.Time) *time.Time { return &value }

// SetZones records the deterministic zone enrichment obtained from the
// current connectivity program. It is intentionally separate from Apply so a
// conntrack adapter never has to invent interface metadata.
func (s *RuntimeStore) SetZones(id, source, destination string, connectionTypes ...domain.ConnectionType) (domain.RuntimeSession, error) {
	return s.setZones(id, source, destination, 0, connectionTypes...)
}

func (s *RuntimeStore) Classify(id, source, destination string, generation uint64, kind domain.ConnectionType) (domain.RuntimeSession, error) {
	return s.setZones(id, source, destination, generation, kind)
}

func (s *RuntimeStore) setZones(id, source, destination string, generation uint64, connectionTypes ...domain.ConnectionType) (domain.RuntimeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	if !ok {
		return domain.RuntimeSession{}, ErrSessionMissing
	}
	kind := v.ConnectionType
	if len(connectionTypes) > 0 {
		kind = connectionTypes[0]
	}
	v.HostAddressGeneration = max(v.HostAddressGeneration, generation)
	if v.SourceZone == source && v.DestinationZone == destination && v.ConnectionType == kind {
		return materializeSession(v), nil
	}
	v.SourceZone, v.DestinationZone = source, destination
	v.ConnectionType = kind
	v.Revision++
	s.revision++
	s.queryRevision++
	return materializeSession(v), nil
}

func (s *RuntimeStore) List() []domain.RuntimeSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.RuntimeSession, 0, len(s.byID))
	for _, v := range s.byID {
		out = append(out, materializeSession(v))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Observation accounting only needs these scalar fields. Callers asking for
// a full snapshot still receive independent tuple and inspection values.
func observationView(v *activeSession, full bool) domain.RuntimeSession {
	if full {
		return materializeSession(v)
	}
	return domain.RuntimeSession{SessionID: v.SessionID, PolicyGeneration: v.PolicyGeneration,
		CacheState: v.CacheState, SourceZone: v.SourceZone, DestinationZone: v.DestinationZone,
		HostAddressGeneration: v.HostAddressGeneration}
}

func translatedTuple(reply *domain.Tuple) *domain.Tuple {
	if reply == nil || !reply.Valid() {
		return nil
	}
	value := reply.Reverse()
	return &value
}

func (s *RuntimeStore) Query(filter SessionFilter, page Page) PageResult {
	if page.Size <= 0 {
		page.Size = 100
	}
	page.Size = min(page.Size, 500)
	page.Number = max(page.Number, 1)
	type row struct {
		id      string
		created time.Time
	}
	collect := func() []row {
		rows := make([]row, 0, len(s.byID))
		for id, value := range s.byID {
			if matches(value, filter) {
				rows = append(rows, row{id, value.CreatedAt})
			}
		}
		return rows
	}
	order := func(rows []row) {
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].created.Equal(rows[j].created) {
				return rows[i].id < rows[j].id
			}
			return rows[i].created.Before(rows[j].created)
		})
	}
	s.mu.RLock()
	rows, revision := collect(), s.queryRevision
	s.mu.RUnlock()
	order(rows)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if revision != s.queryRevision {
		rows = collect()
		order(rows)
	}
	start := len(rows)
	if page.Number-1 <= len(rows)/page.Size {
		start = (page.Number - 1) * page.Size
	}
	end := min(start+page.Size, len(rows))
	var items []domain.RuntimeSession
	if end > start {
		items = make([]domain.RuntimeSession, 0, end-start)
		for _, key := range rows[start:end] {
			items = append(items, materializeSession(s.byID[key.id]))
		}
	}
	return PageResult{Items: items, Page: page.Number, PageSize: page.Size, Total: len(rows), HasMore: end < len(rows), StoreRevision: s.revision, SnapshotTime: time.Now().UTC()}
}

func matches(v *activeSession, f SessionFilter) bool {
	if f.monitor != nil && !f.monitor.matches(v) {
		return false
	}
	if f.ExcludeProxyUpstream && v.ProxyUpstream {
		return false
	}
	if f.ConnectionType != "" && v.ConnectionType != f.ConnectionType {
		return false
	}
	matchesTuple := func(o domain.Tuple) bool {
		if f.SourceIP != "" && !strings.EqualFold(o.SrcIP.String(), f.SourceIP) {
			return false
		}
		if f.DestinationIP != "" && !strings.EqualFold(o.DstIP.String(), f.DestinationIP) {
			return false
		}
		if f.Protocol != 0 && o.Protocol != f.Protocol {
			return false
		}
		return true
	}
	switch f.TupleView {
	case "translated":
		if v.ReplyTuple == nil || !v.ReplyTuple.Valid() || !matchesTuple(v.ReplyTuple.Reverse()) {
			return false
		}
	case "any":
		if !matchesTuple(v.Identity.Original) &&
			(v.ReplyTuple == nil || !v.ReplyTuple.Valid() || !matchesTuple(v.ReplyTuple.Reverse())) {
			return false
		}
	default:
		if !matchesTuple(v.Identity.Original) {
			return false
		}
	}
	if f.SourceZone != "" && !strings.EqualFold(v.SourceZone, f.SourceZone) {
		return false
	}
	if f.DestinationZone != "" && !strings.EqualFold(v.DestinationZone, f.DestinationZone) {
		return false
	}
	if f.State != "" && v.State != f.State {
		return false
	}
	if f.Decision != "" && v.EffectiveDecision != f.Decision && v.Decision != f.Decision {
		return false
	}
	return true
}

// ExpiredCandidates only selects suspected expiry; it never closes a flow.
// The engine must verify each candidate against the kernel outside this lock.
func (s *RuntimeStore) ExpiredCandidates(now time.Time, budget int) ([]domain.RuntimeSession, int, time.Duration) {
	if budget <= 0 {
		budget = 512
	}
	type expiryEntry struct {
		id       string
		deadline time.Time
	}
	s.mu.RLock()
	due := make([]expiryEntry, 0)
	totalDue := 0
	var oldest time.Duration
	for id, value := range s.byID {
		if value.ExpiresAt != nil && !value.ExpiresAt.After(now) {
			totalDue++
			age := now.Sub(*value.ExpiresAt)
			if age > oldest {
				oldest = age
			}
			if !s.expiryRetryAfter[id].After(now) {
				due = append(due, expiryEntry{id: id, deadline: *value.ExpiresAt})
			}
		}
	}
	s.mu.RUnlock()
	sort.Slice(due, func(i, j int) bool {
		if due[i].deadline.Equal(due[j].deadline) {
			return due[i].id < due[j].id
		}
		return due[i].deadline.Before(due[j].deadline)
	})
	candidates := make([]domain.RuntimeSession, 0, min(len(due), budget))
	s.mu.RLock()
	for _, entry := range due {
		if len(candidates) >= budget {
			break
		}
		value := s.byID[entry.id]
		if value != nil && value.ExpiresAt != nil && value.ExpiresAt.Equal(entry.deadline) &&
			!value.ExpiresAt.After(now) && !s.expiryRetryAfter[entry.id].After(now) {
			candidates = append(candidates, materializeSession(value))
		}
	}
	s.mu.RUnlock()
	return candidates, totalDue, oldest
}

func (s *RuntimeStore) expiryCandidateLocked(candidate domain.RuntimeSession, now time.Time) (*activeSession, bool) {
	current := s.byID[candidate.SessionID]
	if current == nil || current.Identity != candidate.Identity || current.Revision != candidate.Revision ||
		!current.LastObservedAt.Equal(candidate.LastObservedAt) || current.ObservationVersion != candidate.ObservationVersion || current.ExpiresAt == nil || candidate.ExpiresAt == nil ||
		!current.ExpiresAt.Equal(*candidate.ExpiresAt) || current.ExpiresAt.After(now) {
		return nil, false
	}
	return current, true
}

func (s *RuntimeStore) ExpiryCandidateCurrent(candidate domain.RuntimeSession, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.expiryCandidateLocked(candidate, now)
	return ok
}

// CloseVerifiedExpired is only called after a targeted, successful ENOENT
// response for the candidate identity. The final comparison defeats a
// concurrent NEW/UPDATE/DESTROY or resync during the kernel round trip.
func (s *RuntimeStore) CloseVerifiedExpired(candidate domain.RuntimeSession, now time.Time) (domain.RuntimeSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.expiryCandidateLocked(candidate, now)
	if !ok {
		return domain.RuntimeSession{}, false
	}
	return s.closeLocked(candidate.SessionID, current, "verified conntrack expiry", now.UTC()), true
}

func (s *RuntimeStore) DeferExpired(candidate domain.RuntimeSession, now time.Time, reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.expiryCandidateLocked(candidate, now)
	if !ok {
		return false
	}
	s.expiryRetryAfter[current.SessionID] = now.Add(30 * time.Second)
	if current.Quality.TrackingStatus != domain.TrackingStale || current.Quality.Reason != reason {
		current.Quality.TrackingStatus = domain.TrackingStale
		current.Quality.Reason = reason
		current.Revision++
		s.revision++
		s.queryRevision++
	}
	return true
}

// PruneClosed bounds recent correlation records independently of kernel-flow
// expiry. It never changes a live session or a kernel guard.
func (s *RuntimeStore) PruneClosed(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneClosedLocked(now)
}

func (s *RuntimeStore) pruneClosedLocked(now time.Time) {
	for key, retired := range s.retiredTelemetry {
		if !retired.RemoveAfter.IsZero() && !retired.RemoveAfter.After(now) {
			delete(s.retiredTelemetry, key)
		}
	}
	cutoff := now.Add(-s.limits.ClosedTTL)
	kept := s.closed[:0]
	for _, value := range s.closed {
		if value.ClosedAt != nil && value.ClosedAt.After(cutoff) {
			kept = append(kept, value)
		}
	}
	s.stats.HistoryExpired += uint64(len(s.closed) - len(kept))
	clear(s.closed[len(kept):])
	s.closed = kept
	tombs := s.tombstones[:0]
	for _, value := range s.tombstones {
		if value.At.After(cutoff) {
			tombs = append(tombs, value)
		}
	}
	clear(s.tombstones[len(tombs):])
	s.tombstones = tombs
}

// DashboardCounts reads both gauges under the same owner lock, without cloning sessions.
func (s *RuntimeStore) DashboardCounts(generation uint64) (active, allowed uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.byID {
		if v.ProxyUpstream {
			continue
		}
		active++
		if v.EffectiveDecision == domain.DecisionAllow && v.DecisionGeneration == generation && v.InvalidatedAt == nil && !v.Revoked {
			allowed++
		}
	}
	return
}
func (s *RuntimeStore) Stats() RuntimeStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.stats
	out.Active = uint64(len(s.byID))
	return out
}
func (s *RuntimeStore) Revision() uint64 { s.mu.RLock(); defer s.mu.RUnlock(); return s.revision }
func (s *RuntimeStore) Capacity() int    { return s.limits.MaxSessions }
