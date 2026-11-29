package frr

import (
	"bytes"
	"testing"
)

func TestPreserveGlobalsDoesNotExemptRoutingOrAcceptInjectedHostname(t *testing.T) {
	desired := []byte("frr defaults traditional\nroute-map ngfw_fib deny 10\nend\n")
	actual := []byte("hostname lab\nip forwarding\nipv6 forwarding\nroute-map rogue permit 10\n ip ospf cost 99\n")
	out, e := preserveGlobals(desired, actual)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.HasPrefix(out, []byte("hostname lab\nip forwarding\nipv6 forwarding\n")) || bytes.Contains(out, []byte("rogue")) || bytes.Contains(out, []byte("cost 99")) {
		t.Fatalf("unowned route became desired: %s", out)
	}
	for _, raw := range [][]byte{nil, []byte("hostname x;command\n"), []byte("ip forwarding\nno ip forwarding\n")} {
		if _, e := preserveGlobals(desired, raw); e == nil {
			t.Fatal("ambiguous globals accepted")
		}
	}
	if raw, e := preserveGlobals(desired, []byte("hostname daemon\nhostname shell\n")); e != nil || !bytes.Contains(raw, []byte("hostname daemon\nhostname shell\n")) {
		t.Fatal("native integrated hostnames rejected", e)
	}
}
