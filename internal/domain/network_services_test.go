package domain

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNetworkServicesStrictDecodeRejectsAmbiguousOrUnsupportedInput(t *testing.T) {
	for _, raw := range []string{
		`{"schema":1,"routing":{"vrf":"blue"}}`,
		`{"schema":1,"ipvs":{}}`,
		`{"schema":1,"schema":2}`,
		`{"schema":1,"routing":{"enabled":false,"enabled":true}}`,
		`{"Schema":1}`, `{"schema":null}`, `{"enabled":null}`, `null`,
		`{"schema":1} {}`, `{"schema":1,"routing":{"bgp":{"local_asn":4294967296}}}`,
		`{"schema":1,"load_balancer":{"services":[{"mode":"TCP","raw_acl":"accept"}]}}`,
	} {
		t.Run(raw, func(t *testing.T) {
			var c NetworkServicesConfig
			if err := json.Unmarshal([]byte(raw), &c); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		})
	}
	var c NetworkServicesConfig
	if err := json.Unmarshal([]byte(`{"schema":1,"enabled":false,"routing":{"ospf":{"interfaces":[{"interface_id":"wan","passive":false}]}}}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.Routing.OSPF.Interfaces[0].Passive == nil || *c.Routing.OSPF.Interfaces[0].Passive {
		t.Fatal("lost explicit false")
	}
	before := CloneNetworkServices(&c)
	if err := json.Unmarshal([]byte(`{"schema":1,"bad":true}`), &c); err == nil || !reflect.DeepEqual(before, &c) {
		t.Fatal("invalid decode changed target")
	}
}

func TestNetworkServicesClonePreservesAllBranchesAndLegacyJSON(t *testing.T) {
	if CloneNetworkServices(nil) != nil {
		t.Fatal("nil became enabled")
	}
	var c NetworkServicesConfig
	raw := `{"schema":1,"routing":{"reachable_prefixes":[]},"wan":{"paths":[{"id":"a"}],"prefixes":[],"health_checks":[{"port":80}]},"load_balancer":{"services":[{"access":{"source_zones":["wan"],"source_cidrs":["0.0.0.0/0"]},"rules":[{"backend_id":"web"}]}],"backends":[{"servers":[{"id":"web"}]}]},"ha":{"groups":[{"addresses":["192.0.2.3/24"],"peers":["192.0.2.4"],"track_interfaces":["wan"],"track_subsystems":["ENGINE"]}],"sync_groups":[{"members":["edge"]}]}}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(c)
	clone := CloneNetworkServices(&c)
	if !reflect.DeepEqual(&c, clone) {
		t.Fatal("clone changed wire values")
	}
	clone.WAN.Paths[0].ID = "changed"
	clone.WAN.HealthChecks[0].Port = 443
	clone.LoadBalancer.Services[0].Access.SourceZones[0] = "changed"
	clone.LoadBalancer.Services[0].Access.SourceCIDRs[0] = "changed"
	clone.LoadBalancer.Services[0].Rules[0].BackendID = "changed"
	clone.LoadBalancer.Backends[0].Servers[0].ID = "changed"
	clone.HA.Groups[0].Addresses[0] = "changed"
	clone.HA.Groups[0].Peers[0] = "changed"
	clone.HA.Groups[0].TrackInterfaces[0] = "changed"
	clone.HA.Groups[0].TrackSubsystems[0] = "changed"
	clone.HA.SyncGroups[0].Members[0] = "changed"
	after, _ := json.Marshal(c)
	if string(before) != string(after) {
		t.Fatal("shared mutable branch")
	}
	legacy, _ := json.Marshal(Config{})
	if strings.Contains(string(legacy), "network_services") {
		t.Fatal("legacy config JSON changed")
	}
	if err := json.Unmarshal(legacy, &Config{}); err != nil {
		t.Fatal(err)
	}
}
