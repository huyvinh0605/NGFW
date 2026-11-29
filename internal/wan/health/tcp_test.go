package health

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestProbeInvalidAndCancelledNeverDials(t *testing.T) {
	target := ProbeTarget{Address: netip.MustParseAddr("203.0.113.1"), Source: netip.MustParseAddr("192.0.2.2"), Port: 443, Interface: "eth0", Timeout: time.Second}
	for _, mutate := range []func(*ProbeTarget){func(p *ProbeTarget) { p.Interface = "../eth0" }, func(p *ProbeTarget) { p.Source = netip.Addr{} }, func(p *ProbeTarget) { p.Port = 0 }, func(p *ProbeTarget) { p.Timeout = 6 * time.Second }, func(p *ProbeTarget) { p.Address = netip.MustParseAddr("::1") }} {
		copy := target
		mutate(&copy)
		if r := ProbeTCP(context.Background(), copy); r.State != "UNKNOWN" || r.Reason != "M5_FIELD_INVALID" {
			t.Fatal(r)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := ProbeTCP(ctx, target); r.Reason != "PROBE_CANCELLED" {
		t.Fatal(r)
	}
}
