package domain

import (
	"errors"
	"time"
)

type ProtectionError string

func (e ProtectionError) Error() string     { return string(e) }
func (e ProtectionError) ErrorCode() string { return string(e) }

const (
	ErrProtectionUnsupported ProtectionError = "PROTECTION_UNSUPPORTED"
	ErrProtectionUnavailable ProtectionError = "PROTECTION_UNAVAILABLE"
	ErrProtectionQuery       ProtectionError = "INVALID_PROTECTION_QUERY"
	ErrProtectionCapacity    ProtectionError = "PROTECTION_CAPACITY"
)

type ProtectionCapabilities struct {
	SchemaVersion    uint16   `json:"schema_version"`
	RuntimeEpoch     string   `json:"runtime_epoch"`
	Modes            []string `json:"modes"`
	VerifiedPostIPS  bool     `json:"verified_post_ips"`
	SessionGuard     bool     `json:"session_guard"`
	AdmissionMetrics []string `json:"admission_metrics"`
	Scopes           []string `json:"scopes"`
	MLState          string   `json:"ml_state"`
	AdmissionState   string   `json:"admission_state"`
	Reason           string   `json:"reason,omitempty"`
}

type ProtectionHealth struct {
	SchemaVersion   uint16                    `json:"schema_version"`
	Configured      bool                      `json:"configured"`
	State           string                    `json:"state"`
	Generation      uint64                    `json:"generation,string"`
	RuntimeEpoch    string                    `json:"runtime_epoch"`
	ObservedAt      time.Time                 `json:"observed_at"`
	Reason          string                    `json:"reason,omitempty"`
	MLState         string                    `json:"ml_state"`
	ConnectionInput *AdmissionConnectionInput `json:"connection_input,omitempty"`
}

// Observability of the shared M2 source is independent of limiter capability.
// This DTO never reports a namespace-wide census as per-policy active quota.
type AdmissionConnectionInput struct {
	Source             string    `json:"source"`
	State              string    `json:"state"`
	Consistency        string    `json:"consistency"`
	Generation         uint64    `json:"generation,string"`
	Topology           uint64    `json:"topology,string"`
	LossVersion        uint64    `json:"loss_version,string"`
	LastCompleteResync uint64    `json:"last_complete_resync,string"`
	LastCompleteAt     time.Time `json:"last_complete_at"`
	EnforcementReady   bool      `json:"enforcement_ready"`
	Reason             string    `json:"reason,omitempty"`
}

type AdmissionStatistics struct {
	Connection      *AdmissionConnectionAccounting `json:"connection_accounting,omitempty"`
	RuleID          string                         `json:"rule_id"`
	Epoch           string                         `json:"epoch"`
	ScopeID         string                         `json:"scope_id,omitempty"`
	Target          string                         `json:"target,omitempty"`
	Direction       string                         `json:"direction,omitempty"`
	AlgorithmID     string                         `json:"algorithm_id,omitempty"`
	Unit            string                         `json:"unit,omitempty"`
	Mode            string                         `json:"mode,omitempty"`
	Observed        *uint64                        `json:"observed,string,omitempty"`
	Admitted        *uint64                        `json:"admitted,string,omitempty"`
	Rejected        *uint64                        `json:"rejected,string,omitempty"`
	WouldReject     *uint64                        `json:"would_reject,string,omitempty"`
	ConfirmedBypass *uint64                        `json:"confirmed_bypass,string,omitempty"`
	SampledAt       time.Time                      `json:"sampled_at"`
	Stale           bool                           `json:"stale"`
	Reason          string                         `json:"reason,omitempty"`
}

// Semantics, not a second connection store. Stock nft does not export an exact
// quota gauge or per-expression allocator-drop count through this adapter.
type AdmissionConnectionAccounting struct {
	Coverage       string `json:"coverage"`
	Release        string `json:"release"`
	Failure        string `json:"failure"`
	GaugeState     string `json:"gauge_state"`
	AllocatorDrops string `json:"allocator_drops_state"`
	ResetReason    string `json:"reset_reason"`
}

func StockConnectionAccounting(mode string) *AdmissionConnectionAccounting {
	failure, coverage := "KERNEL_NATIVE", "SINCE_EPOCH_NEW_UNCONFIRMED"
	if mode == "OBSERVE" {
		failure, coverage = "OBSERVATION_ONLY", "PACKET_OBSERVATION_NO_QUOTA"
	}
	return &AdmissionConnectionAccounting{Coverage: coverage, Release: "NATIVE_CONNLIMIT_GC", Failure: failure,
		GaugeState: "UNKNOWN", AllocatorDrops: "UNKNOWN", ResetReason: "OBJECT_EPOCH_NO_IMPORT"}
}

// A counter's plan-bound context must survive historical events and stale
// samples. Rule IDs alone can be reused by a later configuration generation.
func (s AdmissionStatistics) SameScope(other AdmissionStatistics) bool {
	return s.ScopeID == other.ScopeID && s.Target == other.Target &&
		s.Direction == other.Direction && s.AlgorithmID == other.AlgorithmID
}

func (s AdmissionStatistics) Clone() AdmissionStatistics {
	c := s
	if s.Connection != nil {
		v := *s.Connection
		c.Connection = &v
	}
	for _, p := range []**uint64{&c.Observed, &c.Admitted, &c.Rejected, &c.WouldReject, &c.ConfirmedBypass} {
		if *p != nil {
			v := **p
			*p = &v
		}
	}
	return c
}

type ProtectionStatistics struct {
	SchemaVersion uint16                `json:"schema_version"`
	State         string                `json:"state"`
	RuntimeEpoch  string                `json:"runtime_epoch"`
	Generation    uint64                `json:"generation,string"`
	Items         []AdmissionStatistics `json:"items"`
	Reason        string                `json:"reason,omitempty"`
}

// No ML result/tensor/claim implementation is part of this release.
type ProtectionEvent struct {
	SchemaVersion uint16               `json:"schema_version"`
	EventID       string               `json:"event_id"`
	StreamID      string               `json:"stream_id"`
	Sequence      uint64               `json:"sequence,string"`
	Kind          string               `json:"kind"`
	ObservedAt    time.Time            `json:"observed_at"`
	IngestedAt    time.Time            `json:"ingested_at"`
	SessionID     string               `json:"session_id,omitempty"`
	Generation    uint64               `json:"generation,string"`
	Correlation   string               `json:"correlation"`
	Summary       string               `json:"summary"`
	Admission     *AdmissionStatistics `json:"admission,omitempty"`
}

func (e ProtectionEvent) Clone() ProtectionEvent {
	c := e
	if e.Admission != nil {
		v := e.Admission.Clone()
		c.Admission = &v
	}
	return c
}

type ProtectionEventQuery struct {
	StreamID  string `json:"stream_id,omitempty"`
	After     uint64 `json:"after,string"`
	Limit     uint32 `json:"limit"`
	SessionID string `json:"session_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
}

func (q ProtectionEventQuery) Validate() error {
	if q.Limit < 1 || q.Limit > 200 || len(q.StreamID) > 128 || len(q.SessionID) > 128 {
		return ErrProtectionQuery
	}
	if q.Kind != "" && q.Kind != "ADMISSION" && q.Kind != "COVERAGE" {
		return ErrProtectionQuery
	}
	return nil
}

type ProtectionEventPage struct {
	Items        []ProtectionEvent `json:"items"`
	StreamID     string            `json:"stream_id"`
	NextSequence uint64            `json:"next_sequence,string"`
	GapFrom      *uint64           `json:"gap_from,string,omitempty"`
	Reset        bool              `json:"reset"`
}

func ValidateProtectionEvent(e ProtectionEvent) error {
	if e.SchemaVersion != 1 || e.EventID == "" || len(e.EventID) > 128 || len(e.SessionID) > 128 || len(e.Summary) > 1024 || e.ObservedAt.IsZero() {
		return errors.New("invalid protection event envelope")
	}
	if e.Kind != "ADMISSION" && e.Kind != "COVERAGE" {
		return errors.New("unsupported protection event kind")
	}
	if e.Correlation != "MATCHED" && e.Correlation != "AMBIGUOUS" && e.Correlation != "UNMATCHED" && e.Correlation != "RETIRED" {
		return errors.New("invalid protection event correlation")
	}
	if e.Kind != "ADMISSION" && e.Admission != nil {
		return errors.New("admission statistics require ADMISSION event")
	}
	return nil
}
