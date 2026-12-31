package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
)

func (s *RuntimeServiceAdapter) protectionEpoch() (string, error) {
	if s != nil && s.Runtime == nil {
		return "", domain.ErrProtectionUnsupported
	}
	if s == nil || s.Runtime == nil || s.Runtime.Events == nil || s.Config == nil {
		return "", domain.ErrProtectionUnavailable
	}
	return "protection-" + s.Runtime.Events.StreamID(), nil
}

// flowMLState describes the alert-only flow classifier. Without an IDS/IPS policy
// the sensors see no traffic, so an enabled classifier has nothing to score.
// Worker liveness is reported by inspection health (source "ml").
func flowMLState(c domain.Config) string {
	switch {
	case !domain.FlowMLEnabled(c):
		return "OFF"
	case !domain.UsesM3(c):
		return "INSPECTION_REQUIRED"
	default:
		return "ALERT_ONLY"
	}
}

func (s *RuntimeServiceAdapter) ProtectionCapabilities(ctx context.Context) (domain.ProtectionCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return domain.ProtectionCapabilities{}, err
	}
	epoch, err := s.protectionEpoch()
	if err != nil {
		return domain.ProtectionCapabilities{}, err
	}
	if s.admission != nil {
		scopes := []string{"IPV4_PRE_DNAT_INGRESS_AGGREGATE"}
		if s.admission.reservation.TrackedPriority != 0 {
			scopes = append(scopes, "IPV4_TRACKED_FORWARD_INGRESS_AGGREGATE")
		}
		reason := "Registered aggregate IPv4 backend; live readiness is reported by health. Connection metrics and inspection-selected scopes are unsupported."
		if s.admission.inspection {
			scopes = append(scopes, "IPV4_CONFIGURED_M3_INSPECTION_INGRESS_AGGREGATE")
			reason = "Registered aggregate IPv4 and configured direct-M3 inspection backend; live readiness is reported by health. Connection metrics remain unsupported."
		}
		metrics := []string{"PACKETS_PER_SECOND", "BYTES_PER_SECOND"}
		if s.admission.reservation.ID == dataplane.AdmissionStockCombinedAlgorithm {
			metrics = append(metrics, "CONCURRENT_CONNECTIONS")
			scopes = append(scopes, "IPV4_TCP_UDP_ORIGINAL_NEW_UNCONFIRMED_NGFW_DESTINATION")
			reason = "Registered stock connlimit: explicit TCP/UDP ORIGINAL NGFW/DESTINATION only; no old-flow import; native GC; ENFORCE requires KERNEL_NATIVE; OBSERVE has no quota prediction. Unique connection rate remains unsupported."
		}
		return domain.ProtectionCapabilities{SchemaVersion: 1, RuntimeEpoch: epoch, Modes: []string{"OFF", "OBSERVE", "ENFORCE"}, AdmissionMetrics: metrics, Scopes: scopes, MLState: "ALERT_ONLY", AdmissionState: "SUPPORTED", Reason: reason}, nil
	}
	return domain.ProtectionCapabilities{SchemaVersion: 1, RuntimeEpoch: epoch, Modes: []string{"OFF"}, AdmissionMetrics: []string{}, Scopes: []string{}, MLState: "ALERT_ONLY", AdmissionState: "UNSUPPORTED", Reason: "admission requires a verified platform backend"}, nil
}

func (s *RuntimeServiceAdapter) ProtectionHealth(ctx context.Context) (domain.ProtectionHealth, error) {
	if err := ctx.Err(); err != nil {
		return domain.ProtectionHealth{}, err
	}
	epoch, err := s.protectionEpoch()
	if err != nil {
		return domain.ProtectionHealth{}, err
	}
	if s.admission != nil {
		h, _ := s.admission.View()
		return h, nil
	}
	// Read config+generation from one manager snapshot, not two racing reads.
	c, version, err := s.GetRunningConfig(ctx)
	if err != nil {
		return domain.ProtectionHealth{}, err
	}
	h := domain.ProtectionHealth{SchemaVersion: 1, RuntimeEpoch: epoch, Generation: version.Version, ObservedAt: time.Now().UTC(), State: "OFF", MLState: flowMLState(c), Configured: domain.UsesProtection(c)}
	if h.Configured {
		h.State = "RECOVERY_REQUIRED"
		h.Reason = "running configuration requires an unavailable protection backend"
	}
	return h, nil
}

func (s *RuntimeServiceAdapter) ProtectionStats(ctx context.Context) (domain.ProtectionStatistics, error) {
	if s != nil && s.admission != nil {
		if err := ctx.Err(); err != nil {
			return domain.ProtectionStatistics{}, err
		}
		_, stats := s.admission.View()
		return stats, nil
	}
	h, err := s.ProtectionHealth(ctx)
	if err != nil {
		return domain.ProtectionStatistics{}, err
	}
	return domain.ProtectionStatistics{SchemaVersion: 1, State: h.State, RuntimeEpoch: h.RuntimeEpoch, Generation: h.Generation, Items: []domain.AdmissionStatistics{}, Reason: h.Reason}, nil
}

func (s *RuntimeServiceAdapter) ProtectionEvents(ctx context.Context, q domain.ProtectionEventQuery) (domain.ProtectionEventPage, error) {
	if err := ctx.Err(); err != nil {
		return domain.ProtectionEventPage{}, err
	}
	if err := q.Validate(); err != nil {
		return domain.ProtectionEventPage{}, err
	}
	if s != nil && s.admission != nil {
		return s.admission.events.Query(q)
	}
	h, err := s.ProtectionHealth(ctx)
	if err != nil {
		return domain.ProtectionEventPage{}, err
	}
	if h.Configured {
		return domain.ProtectionEventPage{}, domain.ErrProtectionUnavailable
	}
	// An explicitly disabled feed is empty. An unreachable engine never takes
	// this path: it returns an error above. Generation changes reset its cursor.
	stream := fmt.Sprintf("%s-off-%d", h.RuntimeEpoch, h.Generation)
	return domain.ProtectionEventPage{Items: []domain.ProtectionEvent{}, StreamID: stream, Reset: q.StreamID != "" && q.StreamID != stream || q.After != 0}, nil
}
