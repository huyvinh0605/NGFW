package engine

import (
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
)

// handleFlowML records a flow classifier result as a security alert. It never
// calls the inspection reducer, so it cannot change a session's inspection state
// or create an enforcement intent.
//
// A result arrives minutes after the flow started. A session that is already
// gone from the store will not come back, so an unmatched result is stored as
// uncorrelated once instead of waiting in the pending queue.
func (r *InspectionRuntime) handleFlowML(obs inspection.Observation) {
	event := threatFromFlowML(obs)
	resolution := r.resolver.Resolve(obs)
	event.CorrelationState, event.CorrelationReason = resolution.State, resolution.Reason
	if resolution.State == domain.CorrelationCorrelated && resolution.Session != nil {
		event.SessionID = resolution.Session.SessionID
		event.PolicyID = resolution.Session.MatchedPolicyID
		event.PolicyGeneration = resolution.Session.PolicyGeneration
	}
	stored, added, err := r.security.Add(event)
	if err != nil || !added {
		return
	}
	r.runtime.publish(domain.RuntimeEvent{Kind: domain.EventSecurityAlert, Class: domain.EventClassSecurity, EventID: stored.EventID, SessionID: stored.SessionID, Generation: stored.PolicyGeneration, Timestamp: stored.IngestedAt})
}

func threatFromFlowML(obs inspection.Observation) domain.ThreatEvent {
	ml := *obs.ML
	event := domain.ThreatEvent{
		EventID: obs.ID, ObservedAt: cloneTime(obs.ObservedAt), IngestedAt: time.Now().UTC(), EventClass: "security", Source: "ML",
		SensorID: obs.Source.SensorID, SensorEpoch: obs.Source.SensorEpoch, CaptureMode: obs.Source.Mode,
		ObservedTuple: cloneDomainTuple(obs.Tuple), FlowTuple: cloneDomainTuple(obs.FlowTuple),
		Signature: fmt.Sprintf("ML %s flow behaviour: %d flows, %d ports, %d hosts in 60 s (score %.3f)", ml.Class, ml.Flows, ml.DestPorts, ml.DestIPs, ml.Confidence),
		Category:  "ML_FLOW_BEHAVIOUR", Severity: domain.SeverityMedium, Application: domain.UnknownApplication(), Verdict: domain.VerdictAlert,
		Enforcement: domain.EnforcementResult{Mechanism: domain.EnforcementNone, Scope: domain.EnforcementScopeSession, Status: domain.EnforcementNotRequested, Reason: "flow ML is alert only"},
		ML:          &ml,
	}
	if obs.Tuple != nil {
		event.ProtocolRaw = fmt.Sprint(obs.Tuple.Protocol)
	}
	return event
}
