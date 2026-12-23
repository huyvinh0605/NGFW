// Package control defines bounded supervisor metadata. It carries no HTTP
// payload, private key, executable path, shell command or caller-supplied time.
package control

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

var ErrProtocol = errors.New("WEB_CONTROL_INVALID")

type Component struct {
	Kind           string `json:"kind"`
	Epoch          string `json:"epoch"`
	ArtifactDigest string `json:"artifact_digest"`
	Processes      uint32 `json:"processes"`
	Ready          uint32 `json:"ready"`
	Quarantined    uint32 `json:"quarantined"`
}

func (c Component) Validate() error {
	max := uint32(1)
	switch c.Kind {
	case "SQUID":
		max = 64
	case "NATIVE":
		max = 16
	case "BROKER", "ICAP":
	default:
		return ErrProtocol
	}
	if !domain.ValidGateInstanceID(c.Epoch) || !Digest(c.ArtifactDigest) || c.Processes < 1 || c.Processes > max || c.Ready > c.Processes || c.Quarantined > c.Processes-c.Ready {
		return ErrProtocol
	}
	return nil
}
func (c *Component) UnmarshalJSON(raw []byte) error {
	type plain Component
	var p plain
	if gateipc.DecodeWebObject(raw, &p, "kind", "epoch", "artifact_digest", "processes", "ready", "quarantined") != nil {
		return ErrProtocol
	}
	*c = Component(p)
	return c.Validate()
}

type Components []Component

func (c *Components) UnmarshalJSON(raw []byte) error {
	v, err := gateipc.DecodeWebArray[Component](raw, 4)
	if err != nil {
		return ErrProtocol
	}
	*c = v
	return nil
}
func Digest(v string) bool { return len(v) == 64 && strings.Trim(v, "0123456789abcdef") == "" }

type Heartbeat struct {
	ReapedBarrier    string                `json:"reaped_barrier,omitempty"`
	Runtime          bridge.RuntimeBinding `json:"runtime"`
	PreparationID    string                `json:"preparation_id"`
	DescriptorDigest string                `json:"descriptor_digest"`
	Sequence         gateipc.WebUint64     `json:"sequence"`
	Phase            string                `json:"phase"`
	Components       Components            `json:"components"`
	HTTPReady        bool                  `json:"http_ready"`
	TLSReady         bool                  `json:"tls_ready"`
	CAFingerprint    string                `json:"ca_fingerprint"`
	ActiveRequests   uint32                `json:"active_requests"`
	PendingJobs      uint32                `json:"pending_jobs"`
	RawBytes         gateipc.WebUint64     `json:"raw_bytes"`
	DecodedBytes     gateipc.WebUint64     `json:"decoded_bytes"`
}

func (h Heartbeat) Validate() error {
	if h.Runtime.Validate() != nil || !domain.ValidGateInstanceID(h.PreparationID) || !Digest(h.DescriptorDigest) || h.Sequence == 0 || len(h.Components) != 4 || h.ActiveRequests > 1024 || h.PendingJobs > 128 || h.RawBytes > 1<<30 || h.DecodedBytes > 1<<30 || h.CAFingerprint != "" && !Digest(h.CAFingerprint) {
		return ErrProtocol
	}
	if h.ReapedBarrier != "" && (!domain.ValidGateInstanceID(h.ReapedBarrier) || h.Phase != "QUIESCED" || h.HTTPReady || h.TLSReady) {
		return ErrProtocol
	}
	switch h.Phase {
	case "STARTING", "PREPARED", "ACTIVE", "QUIESCED", "FAILED":
	default:
		return ErrProtocol
	}
	seen := map[string]bool{}
	for _, c := range h.Components {
		if c.Validate() != nil || seen[c.Kind] {
			return ErrProtocol
		}
		seen[c.Kind] = true
	}
	return nil
}
func (h *Heartbeat) UnmarshalJSON(raw []byte) error {
	type plain Heartbeat
	var p plain
	fields := []string{"runtime", "preparation_id", "descriptor_digest", "sequence", "phase", "components", "http_ready", "tls_ready", "ca_fingerprint", "active_requests", "pending_jobs", "raw_bytes", "decoded_bytes"}
	if gateipc.DecodeWebObject(raw, &p, fields...) != nil && gateipc.DecodeWebObject(raw, &p, append(fields, "reaped_barrier")...) != nil {
		return ErrProtocol
	}
	*h = Heartbeat(p)
	return h.Validate()
}

type Directive struct {
	BarrierID        string                `json:"barrier_id,omitempty"`
	Runtime          bridge.RuntimeBinding `json:"runtime"`
	PreparationID    string                `json:"preparation_id"`
	DescriptorDigest string                `json:"descriptor_digest"`
	AckSequence      gateipc.WebUint64     `json:"ack_sequence"`
	Command          string                `json:"command"`
}

func (d Directive) Validate(h Heartbeat) error {
	if h.Validate() != nil || d.Runtime != h.Runtime || d.PreparationID != h.PreparationID || d.DescriptorDigest != h.DescriptorDigest || d.AckSequence != h.Sequence {
		return ErrProtocol
	}
	if d.BarrierID != "" && (d.Command != "QUIESCE" || !domain.ValidGateInstanceID(d.BarrierID)) {
		return ErrProtocol
	}
	switch d.Command {
	case "PREPARE", "ACTIVATE", "QUIESCE":
		return nil
	}
	return ErrProtocol
}
func DecodeDirective(raw json.RawMessage, h Heartbeat) (Directive, error) {
	var d Directive
	fields := []string{"runtime", "preparation_id", "descriptor_digest", "ack_sequence", "command"}
	if gateipc.DecodeWebObject(raw, &d, fields...) != nil && gateipc.DecodeWebObject(raw, &d, append(fields, "barrier_id")...) != nil {
		return d, ErrProtocol
	}
	return d, d.Validate(h)
}
