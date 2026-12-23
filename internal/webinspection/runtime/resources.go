package runtime

import "errors"

var (
	ErrResource     = errors.New("WEB_RESOURCE_UNAVAILABLE")
	ErrResourceBusy = errors.New("WEB_RESOURCE_STILL_POPULATED")
)

// ProcessLimits are deployment resource ceilings, never HTTP/API-supplied
// directives. They are not estimates of CRS memory use: Prepare must separately
// reserve aggregate old+staged capacity and verify actual component readiness.
type ProcessLimits struct {
	MemoryBytes                     uint64
	PIDs                            uint32
	CPUQuotaMicros, CPUPeriodMicros uint64
}

func (l ProcessLimits) Validate() error {
	if l.MemoryBytes < 16<<20 || l.MemoryBytes > 16<<30 || l.PIDs < 8 || l.PIDs > 1024 || l.CPUPeriodMicros < 1000 || l.CPUPeriodMicros > 1000000 || l.CPUQuotaMicros < 1000 || l.CPUQuotaMicros > 64*l.CPUPeriodMicros {
		return ErrResource
	}
	return nil
}

type ProcessUsage struct {
	MemoryBytes, PIDs, OOMKills uint64
	Populated                   bool
}
