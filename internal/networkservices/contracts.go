// Package networkservices holds vendor-independent activation contracts.
// It has no daemon, engine, dataplane or filesystem dependency.
package networkservices

import (
	"fmt"
	"time"
)

type Generation uint64
type ArtifactRef struct {
	RelativePath string `json:"relative_path"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
}
type Prepared struct {
	Subsystem  string        `json:"subsystem"`
	Digest     string        `json:"digest"`
	Generation Generation    `json:"generation"`
	Artifacts  []ArtifactRef `json:"artifacts"`
}
type Snapshot struct {
	Subsystem  string        `json:"subsystem"`
	Digest     string        `json:"digest"`
	Generation Generation    `json:"generation"`
	Artifacts  []ArtifactRef `json:"artifacts"`
	WasEnabled bool          `json:"was_enabled"`
}
type ApplyReceipt struct {
	Subsystem  string     `json:"subsystem"`
	Digest     string     `json:"digest"`
	Generation Generation `json:"generation"`
	Changed    bool       `json:"changed"`
}
type BackendStatus struct {
	Configured  bool       `json:"configured"`
	Reachable   bool       `json:"reachable"`
	Applied     bool       `json:"applied"`
	Operational bool       `json:"operational"`
	Generation  Generation `json:"generation"`
	ObservedAt  time.Time  `json:"observed_at"`
	Reason      string     `json:"reason"`
}
type AdapterError struct {
	Subsystem string
	Phase     string
	Code      string
	Retryable bool
	Cause     error
}

func (e *AdapterError) Error() string     { return fmt.Sprintf("%s %s: %s", e.Subsystem, e.Phase, e.Code) }
func (e *AdapterError) Unwrap() error     { return e.Cause }
func (e *AdapterError) ErrorCode() string { return e.Code }

const (
	ErrUnsupported = "M5_CAPABILITY_UNSUPPORTED"
	ErrValidation  = "M5_FIELD_INVALID"
	ErrConflict    = "M5_RESOURCE_CONFLICT"
	ErrUnavailable = "M5_TOOL_UNAVAILABLE"
	ErrRecovery    = "M5_RECOVERY_REQUIRED"
)

type Clock interface {
	Now() time.Time
	BoottimeNS() int64
}
