package engine

import "github.com/kltngfw/ngfw/internal/domain"

// Connection logging is opt-in for FORWARD policies. IN/OUT snapshots and
// private session watches do not require a retained lifecycle notification.
// Consult the current enabled policy; a removed policy cannot enable logging.
func (r *Runtime) logsConnection(value domain.RuntimeSession, end bool) bool {
	if value.ConnectionType != domain.ConnectionForward || value.MatchedPolicyID == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	start, finish := r.program.ConnectionLogging(value.MatchedPolicyID)
	if end {
		return finish
	}
	return start
}

func (r *Runtime) publishConnection(value domain.RuntimeSession, kind domain.RuntimeEventKind, reason string) {
	if r.logsConnection(value, kind == domain.EventSessionClosed) {
		r.publish(domain.RuntimeEvent{Kind: kind, SessionID: value.SessionID, Generation: value.PolicyGeneration, Revision: value.Revision, Reason: reason})
	}
}

func (r *Runtime) publishDecision(before, after domain.RuntimeSession) {
	// Re-evaluation of counters or the same cached result is not a new decision.
	if before.Decision == after.Decision && before.MatchedPolicyID == after.MatchedPolicyID && before.PolicyGeneration == after.PolicyGeneration && before.DecisionReason == after.DecisionReason {
		return
	}
	// An initial ALLOW is routine connection-start information. A block or an
	// actual change to an existing decision remains independently observable.
	if before.Decision == "" && after.Decision == domain.DecisionAllow && !r.logsConnection(after, false) {
		return
	}
	r.publish(domain.RuntimeEvent{Kind: domain.EventDecisionChanged, SessionID: after.SessionID, Generation: after.PolicyGeneration, Revision: after.Revision, Reason: after.DecisionReason})
}

// Suppress only normal OFF initialization/reselection, never a transition out
// of active, failed or degraded inspection. Observation and enforcement
// notifications have their own producers and do not pass through this gate.
func routineInspectionOff(before *domain.SessionInspection) bool {
	if before == nil {
		return true
	}
	return (before.Mode == "" || before.Mode == domain.InspectionModeOff) &&
		(before.State == "" || before.State == domain.InspectionStateNotRequested) &&
		(before.Enforcement.Status == "" || before.Enforcement.Status == domain.EnforcementNotRequested)
}
