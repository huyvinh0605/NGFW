package management

import (
	"context"
	"slices"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// The API checks advertised availability, then checks legacy policy reachability
// on an OFF copy. It never grants a reservation or rewrites the saved Candidate.
// Commit still runs the engine's registered compiler and native preflight.
func (a *API) admissionValidationProjection(ctx context.Context, candidate domain.Config) (domain.Config, error) {
	client, ok := a.Runtime.(ProtectionRuntimeClient)
	if !ok || candidate.Protection == nil || candidate.Protection.Admission == nil {
		return domain.Config{}, domain.ErrProtectionUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	caps, err := client.ProtectionCapabilities(ctx)
	if err != nil {
		return domain.Config{}, err
	}
	admission := candidate.Protection.Admission
	if caps.SchemaVersion != 1 || caps.RuntimeEpoch == "" || caps.AdmissionState != "SUPPORTED" || !slices.Contains(caps.Modes, admission.Mode) {
		return domain.Config{}, domain.ErrProtectionUnsupported
	}
	for _, rule := range admission.Rules {
		if !slices.Contains(caps.AdmissionMetrics, rule.Metric) {
			return domain.Config{}, domain.ErrProtectionUnsupported
		}
		scope := ""
		switch rule.AlgorithmID {
		case "nft-ipv4-aggregate-token-bucket-v1":
			scope = "IPV4_PRE_DNAT_INGRESS_AGGREGATE"
		case "nft-ipv4-tracked-token-bucket-v1":
			scope = "IPV4_TRACKED_FORWARD_INGRESS_AGGREGATE"
		case "nft-ipv4-inspection-token-bucket-v1":
			scope = "IPV4_CONFIGURED_M3_INSPECTION_INGRESS_AGGREGATE"
		case domain.AdmissionConnectionAlgorithm:
			scope = "IPV4_TCP_UDP_ORIGINAL_NEW_UNCONFIRMED_NGFW_DESTINATION"
		default:
			return domain.Config{}, domain.ErrProtectionUnsupported
		}
		if !slices.Contains(caps.Scopes, scope) || rule.Target == "INSPECTION" && !slices.Contains(caps.Scopes, "IPV4_CONFIGURED_M3_INSPECTION_INGRESS_AGGREGATE") {
			return domain.Config{}, domain.ErrProtectionUnsupported
		}
	}
	candidate.Protection = domain.CloneProtectionConfig(candidate.Protection)
	candidate.Protection.Admission.Mode = "OFF"
	return candidate, nil
}
