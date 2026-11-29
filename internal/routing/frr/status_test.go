package frr

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

func sample(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/" + name + ".json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestDecodeNativeFRR844Evidence(t *testing.T) {
	c := fixture()
	now := time.Now().UTC()
	b, e := DecodeBGP(sample(t, "bgp"), c, 7, now)
	if e != nil || len(b) != 1 || b[0].State != "Established" || b[0].AcceptedPrefixes != 1 || b[0].AdvertisedPrefixes != 2 || b[0].ReceivedPrefixes != nil {
		t.Fatalf("BGP=%#v error=%v", b, e)
	}
	n, e := DecodeOSPFNeighbors(sample(t, "ospf"), c, 7, now)
	if e != nil || len(n) == 0 || n[0].InterfaceID != "peer" || n[0].Generation != 7 {
		t.Fatalf("OSPF=%#v error=%v", n, e)
	}
	i, e := DecodeOSPFInterfaces(sample(t, "interfaces"), c, 7, now)
	if e != nil || len(i) != 2 || !i[0].Passive || i[1].Cost != 10 {
		t.Fatalf("interfaces=%#v error=%v", i, e)
	}
	f, e := DecodeBFD(sample(t, "bfd"), c, 7, now)
	if e != nil || len(f) != 1 || f[0].State != "UP" || f[0].ReceiveMS != 300 {
		t.Fatalf("BFD=%#v error=%v", f, e)
	}
	r, e := DecodeRoutes(sample(t, "routes"), c, 7, now)
	if e != nil {
		t.Fatal(e)
	}
	installed := false
	for _, row := range r {
		if row.Prefix == "203.0.113.0/24" && row.Protocol == "bgp" {
			installed = row.Installed && row.Gateway == "192.0.2.1"
		}
		if row.Protocol == "kernel" && row.Source == "SENTINEL_STATIC" {
			t.Fatal("native kernel row was incorrectly adopted as owned")
		}
	}
	if !installed {
		t.Fatal("lost installed dynamic route")
	}
}
func TestDecodeFailsClosedOnMissingOrInconsistentSchema(t *testing.T) {
	c := fixture()
	now := time.Now()
	for _, raw := range []string{`{}`, `null`, `{"as":65000,"routerId":"192.0.2.2","peers":{"192.0.2.1":{"state":"Established"}}}`} {
		if _, e := DecodeBGP([]byte(raw), c, 1, now); e == nil {
			t.Fatal("missing native fields accepted")
		}
	}
	for _, raw := range []string{`{}`, `{"neighbors":{"192.0.2.1":[{"state":"Full/-","ifaceName":"foreign0","address":"192.0.2.1"}]}}`} {
		if _, e := DecodeOSPFNeighbors([]byte(raw), c, 1, now); e == nil {
			t.Fatal("unbound neighbor accepted")
		}
	}
	if _, e := DecodeRoutes([]byte(`{"203.0.113.0/24":[{"prefix":"198.51.100.0/24","protocol":"bgp","table":254,"metric":0}]}`), c, 1, now); e == nil {
		t.Fatal("route prefix mismatch accepted")
	}
	for _, raw := range []string{`null`, `[{"peer":"192.0.2.1","status":"up"}]`} {
		if _, e := DecodeBFD([]byte(raw), c, 1, now); e == nil {
			t.Fatal("incomplete BFD accepted")
		}
	}
}

var _ domain.RoutingStatus

func TestDecodeBGPManagedBFDWithOmittedEndpoint(t *testing.T) {
	c := fixture()
	c.Interfaces[0].SystemName = "ens33"
	n := c.NetworkServices.Routing.BGP.Neighbors[0]
	n.ID, n.Address = "second", "192.0.2.3"
	c.NetworkServices.Routing.BGP.Neighbors = append(c.NetworkServices.Routing.BGP.Neighbors, n)
	// Real 8.4.4 JSON from the two-peer installed-appliance acceptance.
	rows, err := DecodeBFD(sample(t, "bfd-multi-peer"), c, 7, time.Now())
	if err != nil || len(rows) != 2 || rows[1].Address != n.Address || rows[1].LocalAddress != "192.0.2.2" || rows[1].InterfaceID != "peer" || rows[1].Reason != "ENDPOINT_FROM_CONFIG" || rows[0].Reason != "" {
		t.Fatal(rows, err)
	}
	c.NetworkServices.Routing.BFD.Peers = append(c.NetworkServices.Routing.BFD.Peers, domain.BFDPeer{ID: "ambiguous", Address: n.Address, LocalAddress: "192.0.2.254", InterfaceID: "peer", ProfileID: "fast"})
	if _, err = DecodeBFD(sample(t, "bfd-multi-peer"), c, 7, time.Now()); err == nil {
		t.Fatal("ambiguous native endpoint was attributed to a configured session")
	}
	c.NetworkServices.Routing.BFD.Peers = c.NetworkServices.Routing.BFD.Peers[:1]
	var otherVRF []map[string]any
	if err := json.Unmarshal(sample(t, "bfd-multi-peer"), &otherVRF); err != nil {
		t.Fatal(err)
	}
	otherVRF[1]["vrf"] = "foreign"
	raw, _ := json.Marshal(otherVRF)
	if _, err := DecodeBFD(raw, c, 7, time.Now()); err == nil {
		t.Fatal("foreign VRF session was attributed to default-VRF intent")
	}
}
