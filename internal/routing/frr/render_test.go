package frr

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func fixture() domain.Config {
	c := config.Defaults()
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "lan"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{{ID: "peer", SystemName: "r1", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"192.0.2.2/24"}}, {ID: "lan", SystemName: "lan0", ZoneID: "lan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"10.10.0.1/24"}}, {ID: "mgmt", SystemName: "mgmt0", ZoneID: "mgmt", Mode: domain.InterfaceManagement, AdminState: true, IPv4Addresses: []string{"192.168.100.1/24"}}}
	c.Routes = []domain.Route{{ID: "default", DestinationCIDR: "0.0.0.0/0", Gateway: "192.0.2.1", InterfaceID: "peer", Enabled: true}}
	active := false
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"},
		OSPF:   &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "peer", Area: "0.0.0.0", Passive: &active, NetworkType: "POINT_TO_POINT", BFDProfileID: "fast"}, {InterfaceID: "lan", Area: "0.0.0.0"}}},
		BGP:    &domain.BGPConfig{Enabled: true, LocalASN: 65000, Neighbors: []domain.BGPNeighbor{{ID: "router", Address: "192.0.2.1", RemoteASN: 65001, InterfaceID: "peer", UpdateSource: "192.0.2.2", BFDProfileID: "fast", AF: domain.BGPAddressFamily{Family: "IPV4_UNICAST", ImportRouteMap: "in", ExportRouteMap: "out", RetainReceivedRoutes: true}}}, Networks: []string{"10.10.0.0/24"}},
		BFD:    domain.BFDConfig{Enabled: true, Profiles: []domain.BFDProfile{{ID: "fast"}}, Peers: []domain.BFDPeer{{ID: "router", Address: "192.0.2.1", LocalAddress: "192.0.2.2", InterfaceID: "peer", ProfileID: "fast"}}},
		Policy: domain.RoutePolicy{PrefixLists: []domain.PrefixList{{ID: "remote", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "203.0.113.0/24"}}}, {ID: "local", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "10.10.0.0/24"}}}}, RouteMaps: []domain.RouteMap{{ID: "in", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "remote"}}}, {ID: "out", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "local"}}}}},
	}}
	c.Routes = append(c.Routes, domain.Route{ID: "static-test", DestinationCIDR: "198.18.0.0/24", Gateway: "192.0.2.1", InterfaceID: "peer", Enabled: true})
	r := c.NetworkServices.Routing
	r.BGP.Redistribute = []domain.Redistribution{{Source: "M1_STATIC", RouteMapID: "static_out"}}
	r.Policy.PrefixLists[1].Entries = append(r.Policy.PrefixLists[1].Entries, domain.PrefixListEntry{Sequence: 20, Action: "PERMIT", Prefix: "198.18.0.0/24"}, domain.PrefixListEntry{Sequence: 30, Action: "PERMIT", Prefix: "198.19.0.0/24"})
	max := uint8(32)
	r.Policy.PrefixLists = append(r.Policy.PrefixLists, domain.PrefixList{ID: "static_all", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "0.0.0.0/0", MaxLength: &max}}})
	r.Policy.RouteMaps = append(r.Policy.RouteMaps, domain.RouteMap{ID: "static_out", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "static_all"}}})
	return c
}
func TestRenderGuardedDeterministicAndDoesNotMutate(t *testing.T) {
	c := fixture()
	before, _ := json.Marshal(c)
	raw, e := Render(c, RenderBindings{})
	if e != nil {
		t.Fatal(e)
	}
	again, e := Render(c, RenderBindings{})
	if e != nil || !bytes.Equal(raw, again) {
		t.Fatal("nondeterministic render")
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("renderer mutated intent")
	}
	s := string(raw)
	for _, want := range []string{"ip protocol bgp route-map ngfw_fib", "ip protocol ospf route-map ngfw_fib", "ip prefix-list ngfw_reserved seq 10 permit 0.0.0.0/0\n", "match ip address prefix-list ngfw_reachable\n call u_in", "neighbor 192.0.2.1 maximum-prefix 256", "passive-interface default", "no ip ospf passive", "ip ospf network point-to-point", "profile fast", "match ip address prefix-list ngfw_mgmt"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	for _, bad := range []string{"ngfw_reserved seq 10 permit 0.0.0.0/0 le 32", "\n ip address ", "\nip route ", "default-information originate always", "no bgp ebgp-requires-policy", "ebgp-multihop", "write memory"} {
		if strings.Contains(s, bad) {
			t.Fatalf("unsafe renderer directive %q", bad)
		}
	}
	if output := os.Getenv("NGFW_M5_RENDER_FIXTURE_DIR"); output != "" {
		if !filepath.IsAbs(output) {
			t.Fatal("fixture path must be absolute")
		}
		if e = os.WriteFile(filepath.Join(output, "frr.conf"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRenderMissingOrUnsafeSecretsFailsWithoutOutput(t *testing.T) {
	c := fixture()
	c.NetworkServices.Routing.BGP.Neighbors[0].AuthSecretRef = "peer@1"
	for _, value := range [][]byte{nil, []byte("bad\nno router bgp"), []byte("bad password")} {
		raw, e := Render(c, RenderBindings{Auth: map[string][]byte{"peer@1": value}})
		if e == nil || raw != nil || strings.Contains(e.Error(), "password") {
			t.Fatalf("unsafe secret accepted or disclosed: %q %v", raw, e)
		}
	}
}

func TestReceivedRouteRetentionBoundsFilteredPrefixesToo(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := fixture()
		af := &c.NetworkServices.Routing.BGP.Neighbors[0].AF
		af.MaximumPrefixes, af.RetainReceivedRoutes = 2, retain
		raw, err := Render(c, RenderBindings{})
		if err != nil {
			t.Fatal(err)
		}
		line := "neighbor 192.0.2.1 maximum-prefix 2"
		if retain {
			line += " force"
		}
		if !strings.Contains(string(raw), line+"\n") || strings.Contains(string(raw), "soft-reconfiguration inbound") != retain {
			t.Fatalf("received-prefix memory guard does not match retention=%t", retain)
		}
	}
}
