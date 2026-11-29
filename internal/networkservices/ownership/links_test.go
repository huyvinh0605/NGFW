package ownership

import (
	"context"
	"slices"
	"testing"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

func TestPlannerProtectsAffectedLinksAndForeignDependents(t *testing.T) {
	for _, kind := range []string{"vip", "child", "master", "multipath", "ipv6", "rpdb", "new-address-owner", "vlan-mismatch", "mgmt-mtu"} {
		t.Run(kind, func(t *testing.T) {
			r := newOwnershipRig(t)
			r.target.Interfaces = slices.Clone(r.old.Interfaces)
			r.target.Interfaces[0].MTU = 1400
			switch kind {
			case "vip":
				r.observer.snapshot.Addresses = append(r.observer.snapshot.Addresses, resources.Address{IfIndex: 2, Prefix: "192.0.2.100/24"})
			case "child":
				r.observer.snapshot.Links = append(r.observer.snapshot.Links, resources.Link{Index: 4, Name: "foreign.10", ParentIndex: 2, Kind: "vlan", VLANID: 10})
			case "master":
				r.observer.snapshot.Links[0].MasterIndex = 8
			case "multipath":
				r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, resources.Route{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24"}, Protocol: 99, NextHops: []resources.NextHop{{Device: "eth0", Gateway: "192.0.2.1", Weight: 1}}})
			case "ipv6":
				r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, resources.Route{Key: resources.RouteKey{Family: 6, Table: 254, Type: 1, Prefix: "2001:db8:9::/64", IfIndex: 2}, Protocol: 99})
			case "rpdb":
				r.observer.snapshot.Rules = append(r.observer.snapshot.Rules, resources.RoutingRule{Family: 4, Priority: 990, InputInterface: "eth0"})
			case "new-address-owner":
				r.target.Interfaces[0].IPv4Addresses = append(slices.Clone(r.target.Interfaces[0].IPv4Addresses), "192.0.2.100/24")
				r.observer.snapshot.Addresses = append(r.observer.snapshot.Addresses, resources.Address{IfIndex: 2, Prefix: "192.0.2.100/24"})
			case "vlan-mismatch":
				r.target.Interfaces[0].Mode = domain.InterfaceVLANSub
				r.target.Interfaces[0].ParentInterfaceID = "mgmt"
				r.target.Interfaces[0].VLANID = 20
			case "mgmt-mtu":
				r.target.Interfaces[1].MTU = 1400
			}
			if _, e := r.planner.Plan(context.Background(), r.old, r.target, 7); e == nil {
				t.Fatal("unowned dependent was exposed to M1 mutation")
			}
		})
	}
}

func TestPlannerQuiescesBeforeMTUAddressAndStateChanges(t *testing.T) {
	for _, kind := range []string{"mtu", "address", "down"} {
		t.Run(kind, func(t *testing.T) {
			r := newOwnershipRig(t)
			first := r.prepare(t)
			r.accept(t, first)
			r.target.Interfaces = slices.Clone(r.old.Interfaces)
			switch kind {
			case "mtu":
				r.target.Interfaces[0].MTU = 1400
			case "address":
				r.target.Interfaces[0].IPv4Addresses = []string{"192.0.2.3/24"}
			case "down":
				r.target.NetworkServices = nil
				r.target.Interfaces[0].AdminState = false
			}
			v := resources.Route{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24", IfIndex: 2, Gateway: "192.0.2.1", Metric: 20}, Protocol: 188}
			r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, v)
			p, e := r.planner.Plan(context.Background(), r.old, r.target, 8)
			if e != nil || !p.QuiesceRouting {
				t.Fatal("link mutation lacks a quiescence barrier", e)
			}
			enter(t, r, p)
			ops, _ := dataplane.PlanNetwork(r.old, r.target)
			if _, e = r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e == nil {
				t.Fatal("M1 changed link with a lingering external route")
			}
			r.observer.snapshot.Routes = r.observer.snapshot.Routes[:1]
			if _, e = r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestPlannerAllowsOnlyExactConnectedConsequences(t *testing.T) {
	r := newOwnershipRig(t)
	r.target.Interfaces = slices.Clone(r.old.Interfaces)
	r.target.Interfaces[0].MTU = 1400
	for _, v := range []struct {
		prefix string
		typ    uint8
		table  uint32
	}{{"192.0.2.0/24", 1, 254}, {"192.0.2.2/32", 2, 255}, {"192.0.2.0/32", 3, 255}, {"192.0.2.255/32", 3, 255}} {
		r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, resources.Route{Key: resources.RouteKey{Family: 4, Table: v.table, Type: v.typ, Prefix: v.prefix, IfIndex: 2}, Protocol: 2})
	}
	if _, e := r.planner.Plan(context.Background(), r.old, r.target, 7); e != nil {
		t.Fatal("blocked ordinary kernel consequences", e)
	}
	r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, resources.Route{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "192.0.2.128/25", IfIndex: 2}, Protocol: 2})
	if _, e := r.planner.Plan(context.Background(), r.old, r.target, 7); e == nil {
		t.Fatal("adopted an arbitrary proto-kernel route")
	}
}
