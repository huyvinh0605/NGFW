package observer

import (
	"context"
	"strings"
	"testing"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
)

type strictFixture struct {
	links, addresses, v4, v6 string
	fault                    string
}

func (f strictFixture) Run(_ context.Context, c ex.Command) (ex.Result, error) {
	args := strings.Join(c.Args, " ")
	if c.Tool != ex.IP || c.Phase != ex.Snapshot {
		panic("observer mutation")
	}
	raw := f.v4
	if strings.Contains(args, "link show") {
		raw = f.links
	} else if strings.Contains(args, "address show") {
		raw = f.addresses
	} else if c.Args[0] == "-6" {
		raw = f.v6
	}
	r := ex.Result{Stdout: []byte(raw)}
	switch f.fault {
	case "stderr":
		r.HadStderr = true
	case "truncated":
		r.Truncated = true
	case "exit":
		r.ExitCode = 2
	}
	return r, nil
}
func strictKernelFixture() strictFixture {
	return strictFixture{links: `[{"ifindex":1,"ifname":"lo","mtu":65536},{"ifindex":2,"ifname":"eth0","mtu":1500},{"ifindex":3,"ifname":"eth0.10","mtu":1500,"link_index":2,"linkinfo":{"info_kind":"vlan","info_data":{"id":10}}},{"ifindex":4,"ifname":"vrf0","mtu":1500,"linkinfo":{"info_kind":"vrf"}},{"ifindex":5,"ifname":"slave","master":"vrf0","mtu":1500}]`, addresses: `[{"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.2","prefixlen":24},{"family":"inet6","local":"2001:db8::2","prefixlen":64}]}]`, v4: `[{"dst":"203.0.113.0/24","protocol":186,"nexthops":[{"gateway":"192.0.2.1","dev":"eth0","weight":1},{"gateway":"192.0.2.3","dev":"eth0","weight":2}]}]`, v6: `[{"dst":"2001:db8:1::/64","dev":"eth0","protocol":99}]`}
}
func TestKernelObserverIncludesLinkAddressAndBothFamilies(t *testing.T) {
	f := strictKernelFixture()
	s, e := (IPObserver{Runner: f}).Observe(context.Background())
	if e != nil || len(s.Addresses) != 2 || len(s.Routes) != 2 || s.Routes[1].Key.Family != 6 || s.Links[2].VLANID != 10 || s.Links[2].ParentIndex != 2 || s.Links[4].Master != "vrf0" || s.Routes[0].NextHops[1].Weight != 2 {
		t.Fatalf("incomplete kernel provenance: %#v %v", s, e)
	}
}

func TestKernelObserverRequiresExplicitBootProtocolAndSupportsMulticast(t *testing.T) {
	f := strictKernelFixture()
	f.v4 = `[{"dst":"198.18.0.0/24","dev":"eth0","protocol":3}]`
	f.v6 = `[{"dst":"ff00::/8","dev":"eth0","type":5,"table":255,"protocol":2}]`
	s, e := (IPObserver{Runner: f}).Observe(context.Background())
	if e != nil || s.Routes[0].Protocol != 3 || s.Routes[1].Key.Type != 5 {
		t.Fatal(s, e)
	}
	f.v4 = `[{"dst":"198.18.0.0/24","dev":"eth0"}]`
	if _, e = (IPObserver{Runner: f}).Observe(context.Background()); e == nil {
		t.Fatal("guessed an omitted protocol")
	}
}

func TestKernelObserverDoesNotDiscardOpaqueRouteAttributes(t *testing.T) {
	for _, extra := range []string{`"nhid":7`, `"encap":{"type":"mpls"}`, `"tos":"0x10"`, `"metrics":{"mtu":1400}`, `"flags":["onlink"]`} {
		f := strictKernelFixture()
		f.v4 = `[{"dst":"198.18.0.0/24","dev":"eth0","protocol":4,` + extra + `}]`
		s, e := (IPObserver{Runner: f}).Observe(context.Background())
		if e != nil || !s.Routes[0].Unsupported {
			t.Fatal("lost ownership-relevant attributes", extra, e)
		}
	}
}

func TestKernelObserverPreservesUnavailableNextHopFlags(t *testing.T) {
	f := strictKernelFixture()
	f.v4 = strings.Replace(f.v4, `"weight":1`, `"weight":1,"flags":["dead"]`, 1)
	s, e := (IPObserver{Runner: f}).Observe(context.Background())
	if e != nil || !s.Routes[0].Unsupported || len(s.Routes[0].NextHops[0].Flags) != 1 {
		t.Fatal("lost inactive nexthop evidence", s, e)
	}
}

func TestResolvedBGPNextHopPreservesOwnershipFence(t *testing.T) {
	const group = `{"dst":"203.0.113.0/24","protocol":"186","nhid":20,"nh_info":{"id":20,"group":[{"id":21},{"id":22}],"scope":"0","protocol":"11","flags":[]},"nexthops":[{"gateway":"192.0.2.1","dev":"eth0","weight":1,"flags":[]},{"gateway":"198.18.0.1","dev":"eth0.10","weight":1,"flags":[]}]}`
	const single = `{"dst":"203.0.113.0/24","protocol":"186","nhid":21,"dev":"eth0","gateway":"192.0.2.1","nh_info":{"id":21,"dev":"eth0","gateway":"192.0.2.1","scope":"253","protocol":"11","flags":[]}}`
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{group, true},
		{single, true},
		{strings.Replace(group, `"id":20`, `"id":19`, 1), false},
		{strings.Replace(group, `"id":22`, `"id":21`, 1), false},
		{strings.Replace(group, `"group":`, `"type":"resilient","group":`, 1), false},
		{strings.Replace(group, `"protocol":"186"`, `"protocol":"4"`, 1), false},
		{strings.Replace(single, `"scope":"253"`, `"scope":"253","blackhole":true`, 1), false},
	} {
		f := strictKernelFixture()
		f.v4 = "[" + tc.raw + "]"
		s, err := (IPObserver{Runner: f}).Observe(context.Background())
		if err != nil || !s.Routes[0].Unsupported || s.Routes[0].BGPNextHopResolved != tc.want {
			t.Fatalf("unexpected route proof for %s: %+v %v", tc.raw, s.Routes, err)
		}
	}
}

func TestKernelObserverRejectsAmbiguousAndPartialNativeResults(t *testing.T) {
	for _, kind := range []string{"stderr", "truncated", "exit", "null-links", "null-addresses", "master-null", "bad-address-link", "duplicate-address", "bad-family", "unknown-hop", "zero-weight", "mixed-hop", "excess-hops"} {
		t.Run(kind, func(t *testing.T) {
			f := strictKernelFixture()
			switch kind {
			case "stderr", "truncated", "exit":
				f.fault = kind
			case "null-links":
				f.links = `null`
			case "null-addresses":
				f.addresses = `null`
			case "master-null":
				f.links = `[{"ifindex":2,"ifname":"eth0","master":null}]`
			case "bad-address-link":
				f.addresses = strings.ReplaceAll(f.addresses, `"ifindex":2`, `"ifindex":9`)
			case "duplicate-address":
				f.addresses = `[{"ifindex":2,"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.2","prefixlen":24},{"family":"inet","local":"192.0.2.2","prefixlen":24}]}]`
			case "bad-family":
				f.v6 = f.v4
			case "unknown-hop":
				f.v4 = strings.ReplaceAll(f.v4, `"dev":"eth0"`, `"dev":"missing"`)
			case "zero-weight":
				f.v4 = strings.ReplaceAll(f.v4, `"weight":1`, `"weight":0`)
			case "mixed-hop":
				f.v4 = strings.ReplaceAll(f.v4, `"protocol":186`, `"protocol":186,"dev":"eth0"`)
			case "excess-hops":
				f.v4 = `[{"dst":"203.0.113.0/24","nexthops":[` + strings.TrimSuffix(strings.Repeat(`{"dev":"eth0","weight":1},`, 9), ",") + `]}]`
			}
			if _, e := (IPObserver{Runner: f}).Observe(context.Background()); e == nil {
				t.Fatal("accepted ambiguous/partial kernel state")
			}
		})
	}
}
