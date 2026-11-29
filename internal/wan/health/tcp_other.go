//go:build !linux

package health

import "context"

func probeTCP(context.Context, ProbeTarget) ProbeResult {
	return ProbeResult{State: "UNKNOWN", Reason: "M5_CAPABILITY_UNSUPPORTED"}
}
