package session

import (
	"container/heap"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type InspectionWorkKind uint8

const (
	InspectionAppDeadline InspectionWorkKind = iota + 1
	InspectionGuardRenewal
	InspectionGuardRetry
	InspectionGuardRemoval
)

// InspectionWork identifies a single claim on a session's current scheduled
// work. A claim from a closed session or an earlier coordinator expires.
type InspectionWork struct {
	SessionID  string
	Identity   domain.ConntrackIdentity
	Generation uint64
	Kind       InspectionWorkKind
	Due        time.Time
	Expires    time.Time
	claim      uint64
}

type inspectionWorkEntry struct {
	InspectionWork
	anchor    time.Time
	operation string
	index     int
}

type inspectionWorkHeap []*inspectionWorkEntry

func (h inspectionWorkHeap) Len() int { return len(h) }
func (h inspectionWorkHeap) Less(i, j int) bool {
	if h[i].Due.Equal(h[j].Due) {
		return h[i].SessionID < h[j].SessionID
	}
	return h[i].Due.Before(h[j].Due)
}
func (h inspectionWorkHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *inspectionWorkHeap) Push(value any) {
	entry := value.(*inspectionWorkEntry)
	entry.index = len(*h)
	*h = append(*h, entry)
}
func (h *inspectionWorkHeap) Pop() any {
	index := len(*h) - 1
	entry := (*h)[index]
	(*h)[index] = nil
	*h = (*h)[:index]
	entry.index = -1
	return entry
}

type inspectionSchedule struct {
	enabled bool
	claims  uint64
	byID    map[string]*inspectionWorkEntry
	due     inspectionWorkHeap
}

func (s *inspectionSchedule) remove(id string) {
	entry := s.byID[id]
	if entry == nil {
		return
	}
	if entry.index >= 0 {
		heap.Remove(&s.due, entry.index)
	}
	delete(s.byID, id)
}

func (s *inspectionSchedule) reset(enabled bool) {
	s.enabled = enabled
	s.byID = nil
	s.due = nil
}

func (s *RuntimeStore) RebuildInspectionSchedule(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inspectionTimers.reset(true)
	for _, current := range s.byID {
		s.syncInspectionScheduleLocked(current, now)
	}
}

func (s *RuntimeStore) ClearInspectionSchedule() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inspectionTimers.reset(false)
}

func (s *RuntimeStore) syncInspectionScheduleLocked(current *activeSession, now time.Time) {
	schedule := &s.inspectionTimers
	if !schedule.enabled {
		return
	}
	id := current.SessionID
	previous := schedule.byID[id]
	state := current.Inspection
	if current.Revoked || state == nil || state.Generation < current.PolicyGeneration {
		schedule.remove(id)
		return
	}
	work := InspectionWork{SessionID: id, Identity: current.Identity, Generation: state.Generation}
	var anchor time.Time
	var operation string
	switch {
	case state.Enforcement.Mechanism == domain.EnforcementNFTSessionGuard &&
		state.Enforcement.RequestedAction == domain.DecisionAllow && state.Enforcement.Status != domain.EnforcementApplied:
		work.Kind = InspectionGuardRemoval
		operation = state.Enforcement.OperationID
		work.Due = now.Add(5 * time.Second)
	case state.AppPolicyState == domain.AppPolicyPending && state.AppDeadline != nil:
		work.Kind = InspectionAppDeadline
		anchor, work.Due = *state.AppDeadline, *state.AppDeadline
	case state.RequiresAppGuard() && state.Enforcement.Mechanism == domain.EnforcementNFTSessionGuard &&
		state.Enforcement.RequestedAction == domain.DecisionDrop:
		enforcement := state.Enforcement
		operation = enforcement.OperationID
		switch enforcement.Status {
		case domain.EnforcementApplied:
			work.Kind = InspectionGuardRenewal
			if enforcement.ObservedAt != nil {
				anchor = *enforcement.ObservedAt
			} else if previous != nil && previous.Kind == work.Kind && previous.operation == operation {
				anchor = previous.anchor
			} else {
				anchor = now
			}
			work.Due = anchor.Add(20 * time.Second)
			// The kernel timeout starts no later than the successful readback.
			// Reserve the intent's entire I/O budget in the expiry calculation.
			work.Expires = anchor.Add(domain.InspectionGuardTTL - domain.InspectionIntentTimeout)
		case domain.EnforcementPending, domain.EnforcementUnavailable, domain.EnforcementFailed:
			work.Kind = InspectionGuardRetry
			work.Due = now.Add(5 * time.Second)
		}
	}
	if work.Kind == 0 {
		schedule.remove(id)
		return
	}
	if previous != nil && previous.Kind == work.Kind && previous.Identity == work.Identity &&
		previous.Generation == work.Generation && previous.anchor.Equal(anchor) && previous.operation == operation {
		return
	}
	schedule.remove(id)
	if schedule.byID == nil {
		schedule.byID = make(map[string]*inspectionWorkEntry)
	}
	entry := &inspectionWorkEntry{InspectionWork: work, anchor: anchor, operation: operation}
	schedule.byID[id] = entry
	heap.Push(&schedule.due, entry)
}

func (s *RuntimeStore) TakeDueInspectionWork(now time.Time, limit int) ([]InspectionWork, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	schedule := &s.inspectionTimers
	var items []InspectionWork
	for len(items) < limit && schedule.ready(now) {
		entry := heap.Pop(&schedule.due).(*inspectionWorkEntry)
		schedule.claims++
		entry.claim = schedule.claims
		items = append(items, entry.InspectionWork)
		if entry.Kind == InspectionGuardRenewal && now.Before(entry.Expires) {
			// Watch the expiry even if the asynchronous worker gets stuck.
			// If this fires first, the expired claim cannot update the store.
			entry.Due = entry.Expires
			heap.Push(&schedule.due, entry)
		}
	}
	return items, schedule.ready(now)
}

func (s *inspectionSchedule) ready(now time.Time) bool {
	return len(s.due) > 0 && !s.due[0].Due.After(now)
}

func (s *RuntimeStore) CurrentInspectionWork(work InspectionWork) (domain.RuntimeSession, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry := s.inspectionTimers.byID[work.SessionID]
	current := s.byID[work.SessionID]
	if work.claim == 0 || entry == nil || entry.claim != work.claim || current == nil {
		return domain.RuntimeSession{}, false
	}
	return materializeSession(current), true
}

// RescheduleInspectionWork returns an unfinished claim to the heap. If the
// work changed while it was being handled, sync already owns the next entry.
func (s *RuntimeStore) RescheduleInspectionWork(work InspectionWork, when time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	schedule := &s.inspectionTimers
	entry := schedule.byID[work.SessionID]
	if work.claim == 0 || entry == nil || entry.claim != work.claim {
		return
	}
	entry.claim = 0
	if when.IsZero() {
		schedule.remove(work.SessionID)
		return
	}
	if entry.Kind == InspectionGuardRenewal && work.Due.Before(work.Expires) && when.After(work.Expires) {
		when = work.Expires
	}
	entry.Due = when
	if entry.index >= 0 {
		heap.Fix(&schedule.due, entry.index)
	} else {
		heap.Push(&schedule.due, entry)
	}
}

func (s *RuntimeStore) InspectionScheduleSize() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.inspectionTimers.byID)
}
