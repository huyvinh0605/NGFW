package dataplane

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
)

// AdmissionConnectionPreflight is diagnostic evidence, not an executable plan.
// Namespace-wide conntrack counts cannot identify a selected ingress/policy and
// a multipart dump cannot serialize concurrent packet admission. Keep both
// limitations explicit even when every record has a strong kernel identity.
type AdmissionConnectionPreflight struct {
	SchemaVersion    uint16                     `json:"schema_version"`
	Census           conntrack.ConnectionCensus `json:"census"`
	IdentityBound    bool                       `json:"identity_bound"`
	EnforcementReady bool                       `json:"enforcement_ready"`
	Blockers         []string                   `json:"blockers"`
}

// CollectAdmissionConnectionPreflight reuses the existing read-only M2 source.
// Identity is checked on both sides of the dump, including an empty dump where
// no record is available to detect the wrong source namespace. Neither a
// complete census nor an empty namespace bypasses the kernel backend proof.
// This helper is intentionally absent from the packet and legacy startup paths.
func CollectAdmissionConnectionPreflight(ctx context.Context, source conntrack.CensusSource, probe ProtectionInventoryProbe, boot, namespace string) (AdmissionConnectionPreflight, error) {
	out := AdmissionConnectionPreflight{SchemaVersion: 1, Blockers: []string{
		"ATOMIC_CONNECTION_ADMISSION_NOT_VERIFIED",
		"POLICY_SCOPED_CONNECTION_ACCOUNTING_NOT_VERIFIED",
		"CONNECTION_ALLOCATOR_FAILURE_POLICY_NOT_VERIFIED",
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if probe == nil || boot == "" || namespace == "" {
			return errors.New("connection preflight requires platform identity")
		}
		for _, v := range []struct{ name, expected string }{{"boot", boot}, {"namespace", namespace}} {
			raw, err := probe.ProbeProtection(ctx, v.name)
			if err != nil || strings.TrimSpace(string(raw)) != v.expected {
				return errors.New("connection preflight platform identity unavailable or changed")
			}
		}
		return ctx.Err()
	}
	fail := func(err error) (AdmissionConnectionPreflight, error) {
		out.IdentityBound = false
		out.Census.Complete, out.Census.StrongIdentity = false, false
		out.Census.Connections = nil
		if out.Census.Failure == "" {
			out.Census.Failure = "PREFLIGHT_IDENTITY_UNVERIFIED"
		}
		out.Blockers = append(out.Blockers, out.Census.Failure)
		return out, err
	}
	if err := check(); err != nil {
		return fail(err)
	}
	var err error
	out.Census, err = conntrack.ReadConnectionCensus(ctx, source, boot, namespace, conntrack.DumpLimits{MaxRecords: 32768, MaxBytes: 32 << 20, Deadline: 5 * time.Second})
	if err != nil {
		return fail(err)
	}
	if err = check(); err != nil {
		return fail(err)
	}
	out.IdentityBound = true
	return out, nil
}
