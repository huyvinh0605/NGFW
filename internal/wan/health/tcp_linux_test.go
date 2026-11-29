//go:build linux

package health

import (
	"context"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestProbeBindFailureIsNotAnUnboundRetry(t *testing.T) {
	// This test needs no privileges or reachable remote: ControlContext rejects
	// the fresh socket before connect, which must return capability UNKNOWN.
	target := ProbeTarget{Address: netip.MustParseAddr("127.0.0.1"), Source: netip.MustParseAddr("127.0.0.1"), Port: 1, Interface: "test0", Timeout: 100 * time.Millisecond}
	calls := 0
	r := dialTCP(context.Background(), target, func(_ syscall.RawConn, name string) error {
		calls++
		if name != "test0" {
			t.Fatal(name)
		}
		return syscall.EPERM
	})
	if calls != 1 || r.State != "UNKNOWN" || r.Reason != "M5_CAPABILITY_UNSUPPORTED" {
		t.Fatal(calls, r)
	}
}
