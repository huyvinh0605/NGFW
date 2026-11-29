package config

import (
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestOSPFWithBFDRequiresExplicitAdmissionEndpoints(t *testing.T) {
	c := routingFixture()
	r := c.NetworkServices.Routing
	r.BFD.Enabled = true
	r.BFD.Profiles = []domain.BFDProfile{{ID: "fast"}}
	r.OSPF.Interfaces[0].BFDProfileID = "fast"
	if issues := ValidateRouting(c); len(issues) == 0 {
		t.Fatal("OSPF BFD silently opened a connected subnet")
	}
	r.BFD.Peers = []domain.BFDPeer{{ID: "router", Address: "192.0.2.1", LocalAddress: "192.0.2.2", InterfaceID: "wan0", ProfileID: "fast"}}
	if issues := ValidateRouting(c); len(issues) != 0 {
		t.Fatal("explicit BFD endpoint rejected", issues)
	}
	r.BFD.Peers = nil
	r.BGP.Neighbors[0].BFDProfileID = "fast"
	if issues := ValidateRouting(c); len(issues) != 0 {
		t.Fatal("BGP-created BFD endpoint rejected", issues)
	}
	r.BGP.Neighbors[0].Shutdown = true
	if issues := ValidateRouting(c); len(issues) == 0 {
		t.Fatal("shutdown neighbor provided an active BFD admission endpoint")
	}
}
