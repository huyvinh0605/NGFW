package domain

import (
	"encoding/json"
	"testing"
)

func TestStatusUnionRequiresOneMatchingPayload(t *testing.T) {
	for _, item := range []NetworkStatusItem{{Kind: "route"}, {Kind: "route", BGPNeighbor: &BGPNeighborStatus{}}, {Kind: "route", Route: &RouteStatus{}, BGPNeighbor: &BGPNeighborStatus{}}} {
		if _, e := json.Marshal(item); e == nil {
			t.Fatal("invalid union encoded")
		}
	}
	var item NetworkStatusItem
	if e := json.Unmarshal([]byte(`{"kind":"route","route":{"prefix":"203.0.113.0/24"}}`), &item); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal([]byte(`{"kind":"route","bgp_neighbor":{}}`), &item); e == nil || item.Route == nil {
		t.Fatal("invalid decode mutated target")
	}
}
