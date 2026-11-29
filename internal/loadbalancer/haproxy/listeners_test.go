package haproxy

import (
	"net/netip"
	"testing"
)

func TestListenerPreflightDistinguishesExactOwnedAndForeignSockets(t *testing.T) {
	const procHeader = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	const listeners = procHeader +
		"0: 020200C0:1F98 00000000:0000 0A 00000000:00000000 00:00000000 00000000 60001 0 123\n" +
		"1: 00000000:1F99 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 124\n"
	sockets, err := decodeListeners([]byte(listeners), 4)
	if err != nil || len(sockets) != 2 {
		t.Fatal(sockets, err)
	}
	service := netip.MustParseAddrPort("192.0.2.2:8088")
	next := map[netip.AddrPort]bool{service: true}
	if err := checkListeners(sockets, next, next, 60001); err != nil {
		t.Fatal("own stable listener blocked", err)
	}
	if err := checkListeners(sockets, nil, next, 60001); err == nil {
		t.Fatal("UID alone granted ownership")
	}
	wildcardConflict := map[netip.AddrPort]bool{netip.MustParseAddrPort("192.0.2.2:8089"): true}
	if err := checkListeners(sockets, wildcardConflict, wildcardConflict, 60001); err == nil {
		t.Fatal("foreign wildcard listener overlooked")
	}
}
