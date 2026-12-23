// Package waf contains the Go-only worker protocol and sanitized evidence.
// Native bindings belong in waf/native and must only be imported by the worker.
package waf

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

const MaxMatches = 64

var ErrEvidence = errors.New("WEB_NATIVE_EVIDENCE_INVALID")

// Binding must match the job exactly; a result from an old process/profile
// cannot be turned into evidence for a new request that reused a tuple.
type Binding struct {
	RequestID        string            `json:"request_id"`
	ConnectionID     string            `json:"connection_id"`
	RuntimeEpoch     string            `json:"runtime_epoch"`
	WorkerEpoch      string            `json:"worker_epoch"`
	Generation       gateipc.WebUint64 `json:"generation"`
	ProfileDigest    string            `json:"profile_digest"`
	RulesDigest      string            `json:"rules_digest"`
	RawDigest        string            `json:"raw_digest"`
	InspectionDigest string            `json:"inspection_digest"`
}

func hash(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }
func (b Binding) Validate() error {
	if !domain.ValidGateInstanceID(b.RequestID) || !domain.ValidGateInstanceID(b.ConnectionID) || !domain.ValidGateInstanceID(b.RuntimeEpoch) || !domain.ValidGateInstanceID(b.WorkerEpoch) || b.Generation == 0 || !hash(b.ProfileDigest) || !hash(b.RulesDigest) || !hash(b.RawDigest) || !hash(b.InspectionDigest) {
		return ErrEvidence
	}
	return nil
}
func (b *Binding) UnmarshalJSON(raw []byte) error {
	type plain Binding
	var v plain
	if err := gateipc.DecodeWebObject(raw, &v, "request_id", "connection_id", "runtime_epoch", "worker_epoch", "generation", "profile_digest", "rules_digest", "raw_digest", "inspection_digest"); err != nil {
		return ErrEvidence
	}
	if err := Binding(v).Validate(); err != nil {
		return err
	}
	*b = Binding(v)
	return nil
}

// NativeMatch deliberately has no free-text message, matched_data, URI, tags
// or callback log field. The native shim exports numeric facts only.
type NativeMatch struct {
	RuleID   uint64 `json:"rule_id"`
	Phase    uint8  `json:"phase"`
	Severity uint8  `json:"severity"`
}

type NativeResult struct {
	Binding            Binding       `json:"binding"`
	Completed          bool          `json:"completed"`
	BodyComplete       bool          `json:"body_complete"`
	PhasesRun          PhaseList     `json:"phases_run"`
	ProcessorError     string        `json:"processor_error"`
	Intervention       bool          `json:"intervention"`
	InterventionStatus *uint16       `json:"intervention_status"`
	AnomalyScore       *uint32       `json:"anomaly_score"`
	ScoreSource        string        `json:"score_source"`
	Matches            NativeMatches `json:"matches"`
	TruncatedMatches   uint32        `json:"truncated_matches"`
	DurationMS         uint32        `json:"duration_ms"`
}

type RuleMatch struct {
	RuleID    string `json:"rule_id"`
	Phase     uint8  `json:"phase"`
	Severity  string `json:"severity"`
	MessageID string `json:"message_id"`
}
type InspectionResult struct {
	Binding            Binding     `json:"binding"`
	Detector           string      `json:"detector"`
	Coverage           string      `json:"coverage"`
	Scope              string      `json:"scope"`
	Completed          bool        `json:"completed"`
	BodyComplete       bool        `json:"body_complete"`
	PhasesRun          PhaseList   `json:"phases_run"`
	ProcessorError     string      `json:"processor_error"`
	WouldBlock         bool        `json:"would_block"`
	InterventionStatus *uint16     `json:"intervention_status"`
	AnomalyScore       *uint32     `json:"anomaly_score"`
	ScoreSource        string      `json:"score_source"`
	Matches            []RuleMatch `json:"matches"`
	TruncatedMatches   uint32      `json:"truncated_matches"`
	DurationMS         uint32      `json:"duration_ms"`
}

// SanitizeNativeResult whitelists structured facts and rejects contradictions.
// It never decides policy or infers a numeric score from alert counts. An early
// disruptive stop may justify blocking but is only PARTIAL coverage.
func SanitizeNativeResult(in NativeResult, expected Binding) (InspectionResult, error) {
	if expected.Validate() != nil || in.Binding != expected || len(in.Matches) > MaxMatches || in.DurationMS > 30000 || len(in.PhasesRun) > 2 {
		return InspectionResult{}, ErrEvidence
	}
	for i, p := range in.PhasesRun {
		if p != uint8(i+1) {
			return InspectionResult{}, ErrEvidence
		}
	}
	switch in.ProcessorError {
	case "NONE", "BODY_PARSE_ERROR", "BODY_LIMIT", "NATIVE_ERROR", "NATIVE_TIMEOUT", "WORKER_UNAVAILABLE", "QUEUE_FULL":
	default:
		return InspectionResult{}, ErrEvidence
	}
	if in.Intervention != (in.InterventionStatus != nil) || in.InterventionStatus != nil && (*in.InterventionStatus < 400 || *in.InterventionStatus > 599) {
		return InspectionResult{}, ErrEvidence
	}
	if in.AnomalyScore == nil && in.ScoreSource != "" || in.AnomalyScore != nil && (in.ScoreSource != "TX.blocking_inbound_anomaly_score" || *in.AnomalyScore > 1000000) {
		return InspectionResult{}, ErrEvidence
	}
	if in.Completed && (in.ProcessorError != "NONE" || !in.BodyComplete || len(in.PhasesRun) == 0 || len(in.PhasesRun) < 2 && !in.Intervention) {
		return InspectionResult{}, ErrEvidence
	}
	if !in.Completed && in.ProcessorError == "NONE" {
		return InspectionResult{}, ErrEvidence
	}
	coverage := "UNAVAILABLE"
	if in.Completed {
		coverage = "PARTIAL"
		if len(in.PhasesRun) == 2 && !in.Intervention {
			coverage = "COMPLETE"
		}
	}
	out := InspectionResult{Binding: expected, Detector: "MODSECURITY", Coverage: coverage, Scope: "REQUEST_ONLY", Completed: in.Completed, BodyComplete: in.BodyComplete,
		PhasesRun: append([]uint8{}, in.PhasesRun...), ProcessorError: in.ProcessorError, WouldBlock: in.Intervention, ScoreSource: in.ScoreSource,
		Matches: make([]RuleMatch, 0, len(in.Matches)), TruncatedMatches: in.TruncatedMatches, DurationMS: in.DurationMS}
	if in.InterventionStatus != nil {
		value := *in.InterventionStatus
		out.InterventionStatus = &value
	}
	if in.AnomalyScore != nil {
		value := *in.AnomalyScore
		out.AnomalyScore = &value
	}
	severity := []string{"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
	for _, m := range in.Matches {
		if m.RuleID == 0 || m.RuleID > 2147483647 || m.Phase < 1 || int(m.Phase) > len(in.PhasesRun) || m.Severity > 7 {
			return InspectionResult{}, ErrEvidence
		}
		out.Matches = append(out.Matches, RuleMatch{RuleID: fmt.Sprint(m.RuleID), Phase: m.Phase, Severity: severity[m.Severity], MessageID: "WAF_RULE_MATCH"})
	}
	return out, nil
}

// Validate checks an adapter handoff again before the ICAP coordinator sends
// evidence to the engine. Only canonical sanitized output is accepted.
func (r InspectionResult) Validate(expected Binding) error {
	if r.Detector != "MODSECURITY" || r.Scope != "REQUEST_ONLY" || len(r.Matches) > MaxMatches {
		return ErrEvidence
	}
	native := NativeResult{Binding: r.Binding, Completed: r.Completed, BodyComplete: r.BodyComplete, PhasesRun: r.PhasesRun, ProcessorError: r.ProcessorError, Intervention: r.WouldBlock, InterventionStatus: r.InterventionStatus, AnomalyScore: r.AnomalyScore, ScoreSource: r.ScoreSource, TruncatedMatches: r.TruncatedMatches, DurationMS: r.DurationMS}
	severities := map[string]uint8{"EMERGENCY": 0, "ALERT": 1, "CRITICAL": 2, "ERROR": 3, "WARNING": 4, "NOTICE": 5, "INFO": 6, "DEBUG": 7}
	for _, m := range r.Matches {
		value, err := strconv.ParseUint(m.RuleID, 10, 64)
		severity, ok := severities[m.Severity]
		if err != nil || fmt.Sprint(value) != m.RuleID || !ok || m.MessageID != "WAF_RULE_MATCH" {
			return ErrEvidence
		}
		native.Matches = append(native.Matches, NativeMatch{RuleID: value, Phase: m.Phase, Severity: severity})
	}
	checked, err := SanitizeNativeResult(native, expected)
	if err != nil || checked.Coverage != r.Coverage {
		return ErrEvidence
	}
	return nil
}
