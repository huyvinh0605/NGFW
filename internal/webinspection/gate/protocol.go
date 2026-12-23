// Package gate is the metadata-only v2 daemon/engine boundary. It does not
// import the engine, native WAF, policy store or conntrack implementation.
package gate

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

var ErrRejected = errors.New("WEB_GATE_REJECTED")

type Operation string

const (
	Open        Operation = "web_open_connection"
	Evaluate    Operation = "web_evaluate_request"
	Release     Operation = "web_confirm_release"
	Forward     Operation = "web_report_forward"
	SyncRuntime Operation = "web_sync_runtime"
)

type Evaluation struct {
	Preview     *domain.RequestBodyPreview
	Runtime     bridge.RuntimeBinding
	Binding     waf.Binding
	Context     domain.RequestContext
	LeaseID     string
	CompleteRaw bool
	RemainingMS uint32
	Result      *waf.InspectionResult
	Failure     string
}

// Explicit v2 metadata avoids silently inheriting a v1 field, omitempty
// semantics or numeric uint64 serialization. Query content is not a field.
type requestMeta struct {
	RequestID        string            `json:"request_id"`
	ConnectionID     string            `json:"connection_id"`
	RequestOrdinal   gateipc.WebUint64 `json:"request_ordinal"`
	HTTPVersion      string            `json:"http_version"`
	Method           string            `json:"method"`
	Scheme           string            `json:"scheme"`
	Host             string            `json:"host"`
	Path             string            `json:"path"`
	QueryPresent     bool              `json:"query_present"`
	HeaderBytes      uint32            `json:"header_bytes"`
	BodyBytes        uint32            `json:"body_bytes"`
	DecodedBodyBytes uint32            `json:"decoded_body_bytes"`
}

func (m *requestMeta) UnmarshalJSON(raw []byte) error {
	type plain requestMeta
	var v plain
	if gateipc.DecodeWebObject(raw, &v, "request_id", "connection_id", "request_ordinal", "http_version", "method", "scheme", "host", "path", "query_present", "header_bytes", "body_bytes", "decoded_body_bytes") != nil {
		return ErrRejected
	}
	*m = requestMeta(v)
	return nil
}

type bindingWire waf.Binding
type evaluationWire struct {
	Preview     *domain.RequestBodyPreview `json:"body_preview,omitempty"`
	Runtime     bridge.RuntimeBinding      `json:"runtime"`
	Binding     bindingWire                `json:"binding"`
	Context     requestMeta                `json:"context"`
	LeaseID     string                     `json:"lease_id"`
	CompleteRaw bool                       `json:"complete_raw"`
	RemainingMS uint32                     `json:"remaining_ms"`
	Result      *json.RawMessage           `json:"result"`
	Failure     string                     `json:"failure"`
}

func (b *bindingWire) UnmarshalJSON(raw []byte) error {
	type plain bindingWire
	var v plain
	if gateipc.DecodeWebObject(raw, &v, "request_id", "connection_id", "runtime_epoch", "worker_epoch", "generation", "profile_digest", "rules_digest", "raw_digest", "inspection_digest") != nil {
		return ErrRejected
	}
	*b = bindingWire(v)
	return nil
}

func (e Evaluation) Validate() error {
	if e.Preview != nil && (len(e.Preview.Text) > 4096 || len(e.Preview.Format) > 100) {
		return ErrRejected
	}
	if e.Preview != nil && e.Preview.Head != nil {
		h := e.Preview.Head
		if len(h.RequestLine) > 4096 || len(h.Headers) > 8192 || strings.ContainsAny(h.RequestLine, "\r\n\x00") || strings.ContainsRune(h.Headers, '\x00') {
			return ErrRejected
		}
	}
	b := e.Binding
	r := e.Context
	if e.Runtime.Validate() != nil || !domain.ValidGateInstanceID(e.LeaseID) || !e.CompleteRaw || e.RemainingMS == 0 || e.RemainingMS > 60000 || b.RuntimeEpoch != e.Runtime.RuntimeEpoch || b.WorkerEpoch != e.Runtime.WorkerEpoch || b.Generation != e.Runtime.Generation || b.RequestID != r.RequestID || b.ConnectionID != r.ConnectionID {
		return ErrRejected
	}
	if b.InspectionDigest == "" && e.Result == nil {
		b.InspectionDigest = strings.Repeat("0", 64)
	}
	if b.Validate() != nil || r.RequestOrdinal == 0 || r.HTTPVersion != "HTTP/1.1" || r.Scheme != "http" && r.Scheme != "https" || len(r.Method) == 0 || len(r.Method) > 32 || len(r.Host) == 0 || len(r.Host) > 255 || len(r.Path) > 16<<10 || !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#\r\n\x00") || r.HeaderBytes <= 0 || r.HeaderBytes > 64<<10 || r.BodyBytes < 0 || r.BodyBytes > 1<<20 || r.DecodedBodyBytes < 0 || r.DecodedBodyBytes > 4<<20 || r.Truncated || r.StreamID != nil || r.SessionID != "" || r.BodySHA256 != "" || r.ContentType != "" || r.ContentEncoding != "" {
		return ErrRejected
	}
	for _, v := range []string{r.Method, r.Host, r.Path} {
		for _, ch := range []byte(v) {
			if ch < 33 || ch > 126 {
				return ErrRejected
			}
		}
	}
	if e.Result != nil {
		if e.Failure != "NONE" || e.Result.Validate(e.Binding) != nil {
			return ErrRejected
		}
	} else {
		switch e.Failure {
		case "BODY_PARSE_ERROR", "BODY_LIMIT", "UNSUPPORTED_ENCODING", "NATIVE_ERROR", "NATIVE_TIMEOUT", "WORKER_UNAVAILABLE", "QUEUE_FULL":
		default:
			return ErrRejected
		}
	}
	return nil
}

func (e Evaluation) MarshalJSON() ([]byte, error) {
	if e.Validate() != nil {
		return nil, ErrRejected
	}
	r := e.Context
	w := evaluationWire{Preview: e.Preview, Runtime: e.Runtime, Binding: bindingWire(e.Binding), Context: requestMeta{r.RequestID, r.ConnectionID, gateipc.WebUint64(r.RequestOrdinal), r.HTTPVersion, r.Method, r.Scheme, r.Host, r.Path, r.QueryPresent, uint32(r.HeaderBytes), uint32(r.BodyBytes), uint32(r.DecodedBodyBytes)}, LeaseID: e.LeaseID, CompleteRaw: e.CompleteRaw, RemainingMS: e.RemainingMS, Failure: e.Failure}
	if e.Result != nil {
		raw, err := json.Marshal(e.Result)
		if err != nil {
			return nil, err
		}
		v := json.RawMessage(raw)
		w.Result = &v
	}
	return json.Marshal(w)
}
func (e *Evaluation) UnmarshalJSON(raw []byte) error {
	var w evaluationWire
	fields := []string{"runtime", "binding", "context", "lease_id", "complete_raw", "remaining_ms", "result", "failure"}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return ErrRejected
	}
	if _, ok := keys["body_preview"]; ok {
		fields = append(fields, "body_preview")
	}
	if gateipc.DecodeWebObject(raw, &w, fields...) != nil {
		return ErrRejected
	}
	r := w.Context
	next := Evaluation{Preview: w.Preview, Runtime: w.Runtime, Binding: waf.Binding(w.Binding), Context: domain.RequestContext{RequestID: r.RequestID, ConnectionID: r.ConnectionID, RequestOrdinal: uint64(r.RequestOrdinal), HTTPVersion: r.HTTPVersion, Method: r.Method, Scheme: r.Scheme, Host: r.Host, Path: r.Path, QueryPresent: r.QueryPresent, HeaderBytes: int(r.HeaderBytes), BodyBytes: int(r.BodyBytes), DecodedBodyBytes: int(r.DecodedBodyBytes)}, LeaseID: w.LeaseID, CompleteRaw: w.CompleteRaw, RemainingMS: w.RemainingMS, Failure: w.Failure}
	if w.Result != nil {
		v, err := decodeInspection(*w.Result)
		if err != nil {
			return err
		}
		next.Result = &v
	}
	if next.Validate() != nil {
		return ErrRejected
	}
	*e = next
	return nil
}
func decodeInspection(raw []byte) (waf.InspectionResult, error) {
	var r waf.InspectionResult
	if gateipc.DecodeWebObject(raw, &r, "binding", "detector", "coverage", "scope", "completed", "body_complete", "phases_run", "processor_error", "would_block", "intervention_status", "anomaly_score", "score_source", "matches", "truncated_matches", "duration_ms") != nil || r.Validate(r.Binding) != nil {
		return r, ErrRejected
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var matches []json.RawMessage
	if json.Unmarshal(fields["matches"], &matches) != nil || len(matches) > waf.MaxMatches {
		return r, ErrRejected
	}
	for _, m := range matches {
		var v waf.RuleMatch
		if gateipc.DecodeWebObject(m, &v, "rule_id", "phase", "severity", "message_id") != nil {
			return r, ErrRejected
		}
	}
	return r, nil
}

type request struct {
	Version       uint16          `json:"version"`
	CorrelationID string          `json:"correlation_id"`
	Operation     Operation       `json:"operation"`
	Payload       json.RawMessage `json:"payload"`
}
type response struct {
	Version       uint16            `json:"version"`
	CorrelationID string            `json:"correlation_id"`
	Operation     Operation         `json:"operation"`
	OK            bool              `json:"ok"`
	Code          string            `json:"code"`
	Generation    gateipc.WebUint64 `json:"generation"`
	DecisionID    string            `json:"decision_id"`
	Payload       json.RawMessage   `json:"payload"`
}

func decodeRequest(raw []byte) (request, error) {
	var r request
	if gateipc.DecodeWebObject(raw, &r, "version", "correlation_id", "operation", "payload") != nil || r.Version != 2 || !domain.ValidGateInstanceID(r.CorrelationID) {
		return r, ErrRejected
	}
	switch r.Operation {
	case Open, Evaluate, Release, Forward, SyncRuntime:
	default:
		return r, ErrRejected
	}
	return r, nil
}
func decodePayload(op Operation, raw []byte) (any, bridge.RuntimeBinding, error) {
	switch op {
	case Open:
		v, e := bridge.DecodeConnectionOpen(raw)
		return v, v.Runtime, e
	case Evaluate:
		var v Evaluation
		e := json.Unmarshal(raw, &v)
		return v, v.Runtime, e
	case Release:
		v, e := bridge.DecodeReleaseClaim(raw)
		return v, v.Runtime, e
	case Forward:
		v, e := bridge.DecodeForwardReport(raw)
		return v, v.Runtime, e
	case SyncRuntime:
		var h control.Heartbeat
		err := json.Unmarshal(raw, &h)
		return h, h.Runtime, err
	}
	return nil, bridge.RuntimeBinding{}, ErrRejected
}

type grantWire struct {
	Decision         bridge.ConnectionDecision `json:"decision"`
	DecisionID       string                    `json:"decision_id"`
	ProfileDigest    string                    `json:"profile_digest"`
	RulesDigest      string                    `json:"rules_digest"`
	HeaderBytes      uint32                    `json:"header_bytes"`
	RawBytes         uint32                    `json:"raw_bytes"`
	DecodedBytes     uint32                    `json:"decoded_bytes"`
	MaxRatio         uint32                    `json:"max_ratio"`
	RequestTimeoutMS uint32                    `json:"request_timeout_ms"`
}

func encodeGrant(g bridge.ConnectionGrant) grantWire {
	return grantWire{g.Decision, g.DecisionID, g.ProfileDigest, g.RulesDigest, uint32(g.Limits.HeaderBytes), uint32(g.Limits.RawBytes), uint32(g.Limits.DecodedBytes), uint32(g.Limits.MaxRatio), uint32(g.RequestTimeout / time.Millisecond)}
}
func decodeGrant(raw []byte, in bridge.ConnectionOpen) (bridge.ConnectionGrant, error) {
	var w grantWire
	if gateipc.DecodeWebObject(raw, &w, "decision", "decision_id", "profile_digest", "rules_digest", "header_bytes", "raw_bytes", "decoded_bytes", "max_ratio", "request_timeout_ms") != nil {
		return bridge.ConnectionGrant{}, ErrRejected
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var d bridge.ConnectionDecision
	if gateipc.DecodeWebObject(fields["decision"], &d, "runtime", "connection_id", "connection_ticket", "action", "upstream_ip", "upstream_port", "expires_in_ms") != nil {
		return bridge.ConnectionGrant{}, ErrRejected
	}
	ip, err := netip.ParseAddr(d.UpstreamIP)
	if err != nil || !ip.Is4() || d.Runtime != in.Runtime || d.ConnectionID != in.ConnectionID || !domain.ValidGateInstanceID(d.ConnectionTicket) || !domain.ValidGateInstanceID(w.DecisionID) || d.UpstreamPort == 0 || d.ExpiresInMS == 0 || d.ExpiresInMS > 2000 {
		return bridge.ConnectionGrant{}, ErrRejected
	}
	g := bridge.ConnectionGrant{Decision: d, DecisionID: w.DecisionID, ProfileDigest: w.ProfileDigest, RulesDigest: w.RulesDigest, Limits: body.Limits{HeaderBytes: int(w.HeaderBytes), RawBytes: int(w.RawBytes), DecodedBytes: int(w.DecodedBytes), MaxRatio: int(w.MaxRatio)}, RequestTimeout: time.Duration(w.RequestTimeoutMS) * time.Millisecond}
	switch d.Action {
	case "PLAIN_HTTP", "DECRYPT":
		if !hash(w.ProfileDigest) || !hash(w.RulesDigest) || w.RequestTimeoutMS == 0 || w.RequestTimeoutMS > 60000 {
			return g, ErrRejected
		}
		if _, err = body.EstimateRequestReservation(body.HeaderFacts{Bytes: 1}, g.Limits); err != nil {
			return g, ErrRejected
		}
	case "BLOCK", "BYPASS", "METADATA_ONLY":
	default:
		return g, ErrRejected
	}
	return g, nil
}
func hash(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

type decisionWire struct {
	Action        string            `json:"action"`
	DecisionID    string            `json:"decision_id"`
	PendingTicket string            `json:"pending_ticket"`
	RawDigest     string            `json:"raw_digest"`
	EntityBytes   gateipc.WebUint64 `json:"entity_bytes"`
	BlockStatus   uint16            `json:"block_status"`
}

func encodeDecision(d icap.Decision) decisionWire {
	return decisionWire{d.Action, d.DecisionID, d.PendingTicket, d.RawDigest, gateipc.WebUint64(d.EntityBytes), uint16(d.BlockStatus)}
}
func decodeDecision(raw []byte, in Evaluation) (icap.Decision, error) {
	var w decisionWire
	if gateipc.DecodeWebObject(raw, &w, "action", "decision_id", "pending_ticket", "raw_digest", "entity_bytes", "block_status") != nil {
		return icap.Decision{}, ErrRejected
	}
	d := icap.Decision{Action: w.Action, DecisionID: w.DecisionID, PendingTicket: w.PendingTicket, RawDigest: w.RawDigest, EntityBytes: uint64(w.EntityBytes), BlockStatus: int(w.BlockStatus)}
	if d.Validate() != nil || d.RawDigest != in.Binding.RawDigest || d.EntityBytes != uint64(in.Context.BodyBytes) {
		return d, ErrRejected
	}
	return d, nil
}
