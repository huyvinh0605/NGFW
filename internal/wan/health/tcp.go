// Package health implements bounded diagnostic probes. Results never install a
// route or assert which path will carry a different application connection.
package health

import (
	"context"
	"net/netip"
	"regexp"
	"time"
)

type ProbeTarget struct {
	Address, Source netip.Addr
	Port            uint16
	Interface       string
	Timeout         time.Duration
}

type ProbeResult struct {
	State, Reason string
	Elapsed       time.Duration
}

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func valid(t ProbeTarget) bool {
	return t.Address.Is4() && t.Source.Is4() && t.Address.IsGlobalUnicast() && t.Source.IsGlobalUnicast() && !t.Address.IsLoopback() && !t.Source.IsLoopback() && t.Port != 0 && ifacePattern.MatchString(t.Interface) && t.Timeout >= 100*time.Millisecond && t.Timeout <= 5*time.Second
}

func ProbeTCP(ctx context.Context, target ProbeTarget) ProbeResult {
	if !valid(target) {
		return ProbeResult{State: "UNKNOWN", Reason: "M5_FIELD_INVALID"}
	}
	if ctx.Err() != nil {
		return ProbeResult{State: "UNKNOWN", Reason: "PROBE_CANCELLED"}
	}
	return probeTCP(ctx, target)
}
