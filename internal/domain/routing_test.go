package domain

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCloneRoutingConfigIsolatesEveryMutableBranch(t *testing.T) {
	passive, min, max, preference, med := false, uint8(0), uint8(32), uint32(0), uint32(12)
	source := &RoutingConfig{
		ReachablePrefixes: []string{"203.0.113.0/24"},
		OSPF:              &OSPFConfig{Interfaces: []OSPFInterface{{InterfaceID: "wan", Passive: &passive}}, Redistribute: []Redistribution{{Source: "CONNECTED"}}},
		BGP:               &BGPConfig{Neighbors: []BGPNeighbor{{ID: "r1", AF: BGPAddressFamily{Family: "IPV4_UNICAST"}}}, Networks: []string{"192.168.10.0/24"}, Redistribute: []Redistribution{{Source: "M1_STATIC"}}},
		BFD:               BFDConfig{Profiles: []BFDProfile{{ID: "fast"}}, Peers: []BFDPeer{{ID: "peer"}}},
		Policy:            RoutePolicy{PrefixLists: []PrefixList{{ID: "allowed", Entries: []PrefixListEntry{{Prefix: "0.0.0.0/0", MinLength: &min, MaxLength: &max}}}}, RouteMaps: []RouteMap{{ID: "import", Entries: []RouteMapEntry{{LocalPreference: &preference, MED: &med}}}}},
	}
	before, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	clone := CloneRoutingConfig(source)
	if !reflect.DeepEqual(source, clone) {
		t.Fatal("clone changed stored routing intent")
	}
	clone.RouterID = "192.0.2.2"
	clone.ReachablePrefixes[0] = "198.51.100.0/24"
	clone.OSPF.Enabled = true
	clone.OSPF.Interfaces[0].InterfaceID = "other"
	*clone.OSPF.Interfaces[0].Passive = true
	clone.OSPF.Redistribute[0].Source = "BGP"
	clone.BGP.Enabled = true
	clone.BGP.Neighbors[0].AF.Family = "changed"
	clone.BGP.Networks[0] = "0.0.0.0/0"
	clone.BGP.Redistribute[0].Source = "OSPF"
	clone.BFD.Profiles[0].ID = "other"
	clone.BFD.Peers[0].ID = "other"
	clone.Policy.PrefixLists[0].ID = "other"
	clone.Policy.PrefixLists[0].Entries[0].Prefix = "changed"
	*clone.Policy.PrefixLists[0].Entries[0].MinLength = 8
	*clone.Policy.PrefixLists[0].Entries[0].MaxLength = 24
	clone.Policy.RouteMaps[0].ID = "other"
	*clone.Policy.RouteMaps[0].Entries[0].LocalPreference = 200
	*clone.Policy.RouteMaps[0].Entries[0].MED = 300
	after, err := json.Marshal(source)
	if err != nil || string(before) != string(after) {
		t.Fatalf("clone shared mutable config: %s %v", after, err)
	}
}

func TestRoutingClonePreservesNilEmptyAndExplicitZero(t *testing.T) {
	if CloneRoutingConfig(nil) != nil {
		t.Fatal("nil routing became configured")
	}
	var source RoutingConfig
	if err := json.Unmarshal([]byte(`{"reachable_prefixes":[],"ospf":{"interfaces":[{"passive":false}],"redistribute":[]},"bgp":{"neighbors":[],"networks":[],"redistribute":[]},"bfd":{"profiles":[],"peers":[]},"policy":{"prefix_lists":[{"entries":[{"min_length":0,"max_length":0}]}],"route_maps":[{"entries":[{"local_preference":0,"med":0}]}]}}`), &source); err != nil {
		t.Fatal(err)
	}
	clone := CloneRoutingConfig(&source)
	if !reflect.DeepEqual(&source, clone) {
		t.Fatal("clone changed empty/optional fields")
	}
	before, _ := json.Marshal(&source)
	after, _ := json.Marshal(clone)
	if string(before) != string(after) {
		t.Fatalf("clone changed JSON/checksum input: %s != %s", before, after)
	}
	if clone.OSPF.Interfaces[0].Passive == nil || *clone.OSPF.Interfaces[0].Passive {
		t.Fatal("explicit active OSPF interface lost")
	}
	entry := clone.Policy.RouteMaps[0].Entries[0]
	if entry.LocalPreference == nil || *entry.LocalPreference != 0 || entry.MED == nil || *entry.MED != 0 {
		t.Fatal("explicit zero BGP setters lost")
	}
}
