package config

import (
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestWANEcmpRequiresExplicitMultipathCapacity(t *testing.T) {
	c := routingFixture()
	c.Interfaces = append(c.Interfaces, domain.Interface{ID: "wan1", SystemName: "eth3", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"198.51.100.2/24"}})
	r := c.NetworkServices.Routing
	r.BFD = domain.BFDConfig{Enabled: true, Profiles: []domain.BFDProfile{{ID: "fast", TransmitMS: 300, ReceiveMS: 300, Multiplier: 3}}}
	r.BGP.Neighbors[0].BFDProfileID = "fast"
	n := r.BGP.Neighbors[0]
	n.ID = "peer2"
	n.Address = "198.51.100.1"
	n.InterfaceID = "wan1"
	n.UpdateSource = "198.51.100.2"
	r.BGP.Neighbors = append(r.BGP.Neighbors, n)
	c.NetworkServices.WAN = &domain.WANMultiLinkConfig{Enabled: true, Mode: "FRR_ECMP", Paths: []domain.WANPath{{ID: "a", InterfaceID: "wan0", NeighborID: "peer1"}, {ID: "b", InterfaceID: "wan1", NeighborID: "peer2"}}, Prefixes: []string{"203.0.113.0/24"}}
	for _, maxPaths := range []uint8{0, 1, 2, 4} {
		r.BGP.MaxPaths = maxPaths
		issues := ValidateWAN(c)
		if (len(issues) == 0) != (maxPaths >= 2) {
			t.Fatal(maxPaths, issues)
		}
		if maxPaths < 2 && issues[0].Path != "network_services.routing.bgp.max_paths" {
			t.Fatal(issues)
		}
	}
}
