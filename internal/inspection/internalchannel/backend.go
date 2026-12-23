package internalchannel

import (
	"errors"

	"github.com/kltngfw/ngfw/internal/domain"
)

// Backend is pinned at preparation, never changed on an in-flight request.
type Backend string

const (
	BackendPCAP    Backend = "PCAP"
	BackendShadow  Backend = "SHARED_SHADOW"
	BackendEnforce Backend = "SHARED_ENFORCE"
)

var ErrCapabilityMissing = errors.New("UIE_CAPABILITY_MISSING")

type SensorDemand struct {
	IDS       bool
	SharedIPS bool
	PCAP      bool
}

// PreparationDemand computes process demand without changing direct traffic's
// inspection mode. Shadow keeps PCAP authoritative. This is a preparation-only
// helper; it does not start sensors, install selectors, or select an inspector.
// Enforce deliberately remains unavailable until the real P1 barrier and its
// activation contract are implemented. A caller cannot enable it with a boolean.
func PreparationDemand(direct []domain.InspectionMode, gates []Backend) (SensorDemand, error) {
	var demand SensorDemand
	for _, mode := range direct {
		switch mode {
		case domain.InspectionModeOff:
		case domain.InspectionModeIDS:
			demand.IDS = true
		case domain.InspectionModeIPS:
			demand.SharedIPS = true
		default:
			return SensorDemand{}, ErrUnavailable
		}
	}
	for _, backend := range gates {
		switch backend {
		case "", BackendPCAP:
			demand.PCAP = true // existing configuration defaults
		case BackendShadow:
			demand.PCAP, demand.SharedIPS = true, true
		case BackendEnforce:
			return SensorDemand{}, ErrCapabilityMissing
		default:
			return SensorDemand{}, ErrUnavailable
		}
	}
	return demand, nil
}
