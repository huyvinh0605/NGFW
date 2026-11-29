package connectivity

import (
	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"net/netip"
	"reflect"
	"testing"
)

func routedFixture() domain.Config {
	c := config.Defaults()
	c.Routes = nil
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{{ID: "wan", SystemName: "wan0", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"192.0.2.2/24"}}, {ID: "mgmt", SystemName: "mgmt0", ZoneID: "mgmt", Mode: domain.InterfaceManagement, AdminState: true, IPv4Addresses: []string{"192.168.100.1/24"}}}
	active := false
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"}, OSPF: &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "wan", Area: "0.0.0.0", Passive: &active}}}}}
	return c
}
func TestRoutedZonesUseConfiguredPrefixesAndPreserveLocalManagement(t *testing.T) {
	c := routedFixture()
	p, e := CompileForCapabilities(c, 8, Capabilities{NetworkServices: true})
	if e != nil {
		t.Fatal(e)
	}
	for ip, want := range map[string]string{"203.0.113.5": "wan", "198.51.100.5": "", "192.0.2.2": ZoneLocal, "192.168.100.1": ZoneLocal, "192.168.100.50": "mgmt"} {
		if got := p.InferAddressZone(netip.MustParseAddr(ip)); got != want {
			t.Fatalf("%s zone=%q want=%q", ip, got, want)
		}
	}
	if _, e = CompileForCapabilities(c, 8, Capabilities{}); e == nil {
		t.Fatal("legacy caller enabled unassembled M5")
	}
}
func TestDisabledRoutingKeepsLegacyProgramExactly(t *testing.T) {
	c := routedFixture()
	c.NetworkServices.Enabled = false
	p, e := Compile(c, 8)
	if e != nil {
		t.Fatal(e)
	}
	c.NetworkServices = nil
	old, e := Compile(c, 8)
	if e != nil || !reflect.DeepEqual(p, old) {
		t.Fatal("disabled M5 changed legacy matcher", e)
	}
}
func TestRoutedZoneValidationRejectsManagementAndCrossZoneNexthop(t *testing.T) {
	for _, mutate := range []func(*domain.Config){func(c *domain.Config) { c.NetworkServices.Routing.ZoneID = "mgmt" }, func(c *domain.Config) { c.Interfaces[0].ZoneID = "mgmt" }, func(c *domain.Config) { c.NetworkServices.Routing.ReachablePrefixes = []string{"192.168.100.0/24"} }} {
		c := routedFixture()
		mutate(&c)
		if _, e := Compile(c, 9); e == nil {
			t.Fatal("unsafe routing zone granted")
		}
	}
}
