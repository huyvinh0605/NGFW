package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

func (r *InspectionRuntime) queueInspectionWork(now time.Time, wake chan<- struct{}) {
	if r.runtime == nil || r.runtime.Store == nil {
		return
	}
	items, more := r.runtime.Store.TakeDueInspectionWork(now, 64)
	for _, work := range items {
		lag := uint64(now.Sub(work.Due).Milliseconds())
		for previous := r.scheduleLagMillis.Load(); lag > previous; previous = r.scheduleLagMillis.Load() {
			if r.scheduleLagMillis.CompareAndSwap(previous, lag) {
				break
			}
		}
		if work.Kind == session.InspectionAppDeadline || (!work.Expires.IsZero() && !now.Before(work.Expires)) {
			r.applyInspectionDeadline(work, now)
			continue
		}
		select {
		case r.guardWork <- work:
		default:
			r.retryInspectionWork(work, now.Add(100*time.Millisecond))
		}
	}
	if more {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (r *InspectionRuntime) retryInspectionWork(work session.InspectionWork, when time.Time) {
	r.scheduleRetries.Add(1)
	r.runtime.Store.RescheduleInspectionWork(work, when)
}

func (r *InspectionRuntime) currentInspectionWork(work session.InspectionWork) (domain.RuntimeSession, bool) {
	current, found := r.runtime.Store.CurrentInspectionWork(work)
	return current, found && current.Identity == work.Identity && !current.Revoked &&
		current.Inspection != nil && current.Inspection.Generation == work.Generation &&
		current.PolicyGeneration <= work.Generation &&
		r.runtime.CurrentGeneration() == work.Generation
}

func (r *InspectionRuntime) applyInspectionDeadline(work session.InspectionWork, now time.Time) {
	r.gate.RLock()
	defer r.gate.RUnlock()
	store := r.runtime.Store
	current, ok := r.currentInspectionWork(work)
	if !ok {
		store.RescheduleInspectionWork(work, time.Time{})
		return
	}
	next := current.Inspection.Clone()
	guardExpired := work.Kind == session.InspectionGuardRenewal
	if guardExpired {
		next.Enforcement.Status = domain.EnforcementUnavailable
		next.Enforcement.Reason = "application guard renewal not verified before lease deadline"
		next.Enforcement.ObservedAt = nil
		next.Reason = next.Enforcement.Reason
	} else {
		next.AppPolicyState = domain.AppPolicyUnknownAllowed
		next.Reason = "application detection timeout; fail-open"
	}
	updated, err := store.UpdateInspection(current.SessionID, current.Identity, work.Generation, next.Revision, next)
	if err != nil {
		r.retryInspectionWork(work, now.Add(100*time.Millisecond))
		return
	}
	r.runtime.publish(domain.RuntimeEvent{Kind: domain.EventInspectionStateChanged, Class: domain.EventClassInspection,
		SessionID: updated.SessionID, Generation: work.Generation, Revision: updated.Revision,
		InspectionRevision: updated.Inspection.Revision, Reason: next.Reason})
	if guardExpired {
		r.scheduleMissed.Add(1)
		if invalidated, err := store.Invalidate(current.SessionID, work.Generation, next.Reason, now); err == nil {
			r.runtime.evaluateObserved(invalidated)
		}
	}
}

func (r *InspectionRuntime) executeGuardWork(ctx context.Context, work session.InspectionWork) {
	now := time.Now()
	if !work.Expires.IsZero() && !now.Before(work.Expires) {
		r.runtime.Store.RescheduleInspectionWork(work, work.Expires)
		return
	}
	intent, ok := r.prepareScheduledGuard(work, now)
	if ok && !r.executeIntent(ctx, intent) {
		r.retryInspectionWork(work, time.Now().Add(time.Second))
	}
}

func (r *InspectionRuntime) prepareScheduledGuard(work session.InspectionWork, now time.Time) (domain.InspectionIntent, bool) {
	r.gate.RLock()
	defer r.gate.RUnlock()
	store := r.runtime.Store
	current, ok := r.currentInspectionWork(work)
	if !ok {
		store.RescheduleInspectionWork(work, time.Time{})
		return domain.InspectionIntent{}, false
	}
	intent := domain.InspectionIntent{Kind: domain.IntentRenewAppGuard, OperationID: current.Inspection.Enforcement.OperationID,
		SessionID: current.SessionID, Identity: current.Identity, Generation: work.Generation,
		ExpectedInspectionRevision: current.Inspection.Revision, RequestedAction: domain.DecisionDrop,
		Owner: "APP_POLICY", Reason: "renew active application policy guard"}
	if work.Kind == session.InspectionGuardRemoval {
		intent.Kind, intent.RequestedAction = domain.IntentRemoveAppGuard, domain.DecisionAllow
		intent.Reason = "remove retired application policy guard"
		return intent, true
	}
	if !current.Inspection.RequiresAppGuard() {
		store.RescheduleInspectionWork(work, time.Time{})
		return domain.InspectionIntent{}, false
	}
	if work.Kind == session.InspectionGuardRenewal {
		return intent, true
	}
	view := connectivity.ViewFromTuple(policyTupleForSession(current), current.SourceZone, current.DestinationZone)
	selection := r.runtime.inspectionSelection(view)
	state, reason := EvaluateAppRestriction(selection, current.Inspection.Application, current.Inspection.AppDeadline, now)
	if selection.Mode != domain.InspectionModeIPS || selection.Generation != work.Generation || state != domain.AppPolicyMismatch {
		next := current.Inspection.Clone()
		next.AppPolicyState, next.Reason = state, reason
		next.Enforcement = domain.EnforcementResult{Mechanism: domain.EnforcementNone, Status: domain.EnforcementNotRequested}
		if _, err := store.UpdateInspection(current.SessionID, current.Identity, work.Generation, next.Revision, next); err != nil {
			r.retryInspectionWork(work, now.Add(time.Second))
		}
		return domain.InspectionIntent{}, false
	}
	intent.Kind = domain.IntentInstallAppGuard
	intent.ExpectedInspectionRevision++
	intent.OperationID = fmt.Sprintf("app-guard-retry-%s-%d", current.SessionID, intent.ExpectedInspectionRevision)
	intent.Reason = reason
	next := current.Inspection.Clone()
	next.Enforcement = unavailableGuard(intent, reason)
	next.Enforcement.Status = domain.EnforcementPending
	if _, err := store.UpdateInspection(current.SessionID, current.Identity, work.Generation, next.Revision, next); err != nil {
		r.retryInspectionWork(work, now.Add(time.Second))
		return domain.InspectionIntent{}, false
	}
	return intent, true
}

func unavailableGuard(intent domain.InspectionIntent, reason string) domain.EnforcementResult {
	return domain.EnforcementResult{Mechanism: domain.EnforcementNFTSessionGuard, Scope: domain.EnforcementScopeSession,
		RequestedAction: intent.RequestedAction, Status: domain.EnforcementUnavailable, Reason: reason, OperationID: intent.OperationID}
}
