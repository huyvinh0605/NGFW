package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func routingFixture() domain.Config {
	c := Defaults()
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "lan"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{
		{ID: "wan0", SystemName: "eth0", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "wan", IPv4Addresses: []string{"192.0.2.2/24"}},
		{ID: "lan0", SystemName: "eth1", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "lan", IPv4Addresses: []string{"10.10.0.1/24"}},
		{ID: "mgmt0", SystemName: "eth2", Mode: domain.InterfaceManagement, AdminState: true, ZoneID: "mgmt", IPv4Addresses: []string{"192.168.100.1/24"}},
	}
	active := false
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"},
		OSPF:   &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "wan0", Area: "0.0.0.0", Passive: &active}, {InterfaceID: "lan0", Area: "0.0.0.0"}}},
		BGP:    &domain.BGPConfig{Enabled: true, LocalASN: 65000, Neighbors: []domain.BGPNeighbor{{ID: "peer1", Address: "192.0.2.1", RemoteASN: 65001, InterfaceID: "wan0", UpdateSource: "192.0.2.2", AF: domain.BGPAddressFamily{Family: "IPV4_UNICAST", ImportRouteMap: "in", ExportRouteMap: "out"}}}, Networks: []string{"10.10.0.0/24"}},
		Policy: domain.RoutePolicy{PrefixLists: []domain.PrefixList{{ID: "remote", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "203.0.113.0/24"}}}, {ID: "local", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "10.10.0.0/24"}}}}, RouteMaps: []domain.RouteMap{{ID: "in", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "remote"}}}, {ID: "out", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "local"}}}}},
	}}
	return c
}

func TestNetworkValidationIsPureAndLegacyJSONUnchanged(t *testing.T) {
	c := routingFixture()
	before, _ := json.Marshal(c)
	if issues := (Validator{}).Validate(c); len(issues) > 0 {
		t.Fatal(issues)
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("validation mutated stored config/defaults")
	}
	c.NetworkServices = nil
	legacy, _ := json.Marshal(c)
	if bytes.Contains(legacy, []byte("network_services")) {
		t.Fatal("optional subtree leaked into legacy JSON")
	}
	if issues := ValidateNetworkServices(c); len(issues) != 0 {
		t.Fatal(issues)
	}
}

func TestNetworkValidationRejectsUnsafeRoutingBeforeApply(t *testing.T) {
	tests := []struct {
		name, path string
		mutate     func(*domain.Config)
	}{
		{"schema", "schema", func(c *domain.Config) { c.NetworkServices.Schema = 2 }},
		{"mgmt-adjacency", "interface_id", func(c *domain.Config) { c.NetworkServices.Routing.OSPF.Interfaces[0].InterfaceID = "mgmt0" }},
		{"passive-default", "interfaces", func(c *domain.Config) { c.NetworkServices.Routing.OSPF.Interfaces[0].Passive = nil }},
		{"off-link", "neighbors[0]", func(c *domain.Config) { c.NetworkServices.Routing.BGP.Neighbors[0].Address = "198.51.100.1" }},
		{"broadcast", "neighbors[0]", func(c *domain.Config) { c.NetworkServices.Routing.BGP.Neighbors[0].Address = "192.0.2.255" }},
		{"wrong-source", "neighbors[0]", func(c *domain.Config) { c.NetworkServices.Routing.BGP.Neighbors[0].UpdateSource = "192.0.2.99" }},
		{"no-import-policy", "import_route_map", func(c *domain.Config) { c.NetworkServices.Routing.BGP.Neighbors[0].AF.ImportRouteMap = "" }},
		{"unbounded-route-map", "prefix_list_id", func(c *domain.Config) { c.NetworkServices.Routing.Policy.RouteMaps[0].Entries[0].PrefixListID = "" }},
		{"reserved-id", ".id", func(c *domain.Config) { c.NetworkServices.Routing.Policy.PrefixLists[0].ID = "NGFW_admin" }},
		{"secret-command", "auth_secret_ref", func(c *domain.Config) {
			c.NetworkServices.Routing.BGP.Neighbors[0].AuthSecretRef = "password\nno router bgp"
		}},
		{"foreign-network-export", "networks", func(c *domain.Config) { c.NetworkServices.Routing.BGP.Networks = []string{"198.51.100.0/24"} }},
		{"mgmt-route", "reachable_prefixes", func(c *domain.Config) { c.NetworkServices.Routing.ReachablePrefixes = []string{"192.168.100.0/24"} }},
		{"attribute-context", "entries", func(c *domain.Config) {
			n := uint32(100)
			c.NetworkServices.Routing.Policy.RouteMaps[1].Entries[0].LocalPreference = &n
		}},
		{"prefix-retention-cap", "maximum_prefixes", func(c *domain.Config) {
			c.NetworkServices.Routing.BGP.Neighbors[0].AF.MaximumPrefixes = 2048
			c.NetworkServices.Routing.BGP.Neighbors[0].AF.RetainReceivedRoutes = true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := routingFixture()
			tt.mutate(&c)
			issues := ValidateNetworkServices(c)
			found := false
			for _, i := range issues {
				found = found || strings.Contains(i.Path, tt.path)
			}
			if !found {
				t.Fatalf("missing %s in %#v", tt.path, issues)
			}
		})
	}
}

func TestNetworkCandidateIsolationAndFailedActivation(t *testing.T) {
	m, e := NewManager(t.TempDir(), Defaults())
	if e != nil {
		t.Fatal(e)
	}
	c := routingFixture()
	if issues := m.SetCandidate(c); len(issues) > 0 {
		t.Fatal(issues)
	}
	c.NetworkServices.Routing.BGP.Neighbors[0].Address = "198.51.100.99"
	if m.Candidate().NetworkServices.Routing.BGP.Neighbors[0].Address != "192.0.2.1" {
		t.Fatal("candidate aliases caller")
	}
	bad := m.Candidate()
	bad.NetworkServices.Routing.ZoneID = "missing"
	if issues := m.SetCandidateIfValid(bad); len(issues) == 0 {
		t.Fatal("invalid candidate accepted")
	}
	if m.Candidate().NetworkServices.Routing.ZoneID != "wan" {
		t.Fatal("invalid write changed candidate")
	}
	calls := 0
	_, e = m.CommitWithGeneration(context.Background(), "test", "fail", 0, func(_ context.Context, c domain.Config, _ uint64) error {
		calls++
		if c.NetworkServices != nil {
			return errors.New("injected apply failure")
		}
		return nil
	})
	if e == nil || calls != 2 || m.Version().Version != 0 || m.Running().NetworkServices != nil {
		t.Fatal("failed target was published")
	}
}

func TestNetworkCrossSubsystemGuards(t *testing.T) {
	c := routingFixture()
	c.NetworkServices.LoadBalancer = &domain.HAProxyConfig{Enabled: true}
	c.RequestGate = &domain.RequestGateConfig{Enabled: true}
	issues := ValidateResourceConflicts(c)
	if len(issues) != 1 || issues[0].Code != "M5_M4_LB_CONFLICT" {
		t.Fatal(issues)
	}
	c.NetworkServices.Enabled = false
	if issues := ValidateResourceConflicts(c); len(issues) != 0 {
		t.Fatal("disabled feature acquired ownership", issues)
	}
}
