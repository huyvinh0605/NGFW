package config

import (
	"fmt"
	"net/netip"

	"github.com/kltngfw/ngfw/internal/domain"
)

const routingPath = "network_services.routing"

func ValidateRouting(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	if c.NetworkServices == nil || c.NetworkServices.Routing == nil {
		return nil
	}
	r := c.NetworkServices.Routing
	if r.RouterID != "" || r.Enabled {
		v.address(routingPath+".router_id", r.RouterID)
	}
	if r.ZoneID != "" || r.Enabled {
		if !v.zones[r.ZoneID] {
			v.ref(routingPath+".zone_id", "unknown routing zone")
		}
		if v.management[r.ZoneID] {
			v.invalid(routingPath+".zone_id", "MGMT cannot be a routing zone")
		}
	}
	min := 0
	if r.Enabled {
		min = 1
	}
	v.count(routingPath+".reachable_prefixes", len(r.ReachablePrefixes), min, 256)
	seen := map[string]bool{}
	for i, s := range r.ReachablePrefixes {
		p := fmt.Sprintf("%s.reachable_prefixes[%d]", routingPath, i)
		q := v.prefix(p, s)
		if seen[q.String()] {
			v.invalid(p, "duplicate prefix")
		}
		seen[q.String()] = true
		if c.NetworkServices.Enabled && r.Enabled {
			v.protected(p, q, r.ZoneID)
		}
	}
	profiles := map[string]bool{}
	v.count(routingPath+".bfd.profiles", len(r.BFD.Profiles), 0, 16)
	for i, b := range r.BFD.Profiles {
		p := fmt.Sprintf("%s.bfd.profiles[%d]", routingPath, i)
		v.id(p+".id", b.ID, profiles)
		if b.TransmitMS != 0 && (b.TransmitMS < 100 || b.TransmitMS > 60000) {
			v.invalid(p+".transmit_ms", "expected 100..60000, or 0 for 300ms")
		}
		if b.ReceiveMS != 0 && (b.ReceiveMS < 100 || b.ReceiveMS > 60000) {
			v.invalid(p+".receive_ms", "expected 100..60000, or 0 for 300ms")
		}
		if b.Multiplier != 0 && (b.Multiplier < 2 || b.Multiplier > 50) {
			v.invalid(p+".multiplier", "expected 2..50, or 0 for 3")
		}
	}
	v.count(routingPath+".bfd.peers", len(r.BFD.Peers), 0, 128)
	peerIDs, peerTuples := map[string]bool{}, map[string]bool{}
	for j, b := range r.BFD.Peers {
		p := fmt.Sprintf("%s.bfd.peers[%d]", routingPath, j)
		v.id(p+".id", b.ID, peerIDs)
		i, ok := v.iface(p+".interface_id", b.InterfaceID, r.ZoneID)
		a := v.address(p+".address", b.Address)
		local := v.address(p+".local_address", b.LocalAddress)
		if ok && (!onLink(i, a) || !owns(i, local)) {
			v.invalid(p, "BFD requires connected remote and locally assigned source addresses")
		}
		if !profiles[b.ProfileID] {
			v.ref(p+".profile_id", "unknown BFD profile")
		}
		key := b.InterfaceID + "/" + b.Address + "/" + b.LocalAddress
		if peerTuples[key] {
			v.invalid(p, "duplicate BFD endpoint")
		}
		peerTuples[key] = true
	}
	if len(r.BFD.Peers) > 0 && !r.BFD.Enabled {
		v.invalid(routingPath+".bfd.enabled", "configured peers require BFD enabled")
	}
	maps := map[string]bool{}
	for _, m := range r.Policy.RouteMaps {
		maps[m.ID] = true
	}
	if o := r.OSPF; o != nil {
		p := routingPath + ".ospf"
		min = 0
		if o.Enabled {
			min = 1
		}
		v.count(p+".interfaces", len(o.Interfaces), min, 32)
		if o.MaxPaths > 8 {
			v.invalid(p+".max_paths", "expected 1..8, or 0 for 1")
		}
		if o.DefaultOriginate && !maps[o.DefaultRouteMap] {
			v.ref(p+".default_route_map", "default origination requires a route-map")
		}
		ids := map[string]bool{}
		active := 0
		for j, x := range o.Interfaces {
			q := fmt.Sprintf("%s.interfaces[%d]", p, j)
			passive := x.Passive == nil || *x.Passive
			zone := r.ZoneID
			if passive {
				zone = ""
			}
			v.iface(q+".interface_id", x.InterfaceID, zone)
			if ids[x.InterfaceID] {
				v.invalid(q+".interface_id", "duplicate OSPF interface")
			}
			ids[x.InterfaceID] = true
			if !passive {
				active++
			}
			if a, e := netip.ParseAddr(x.Area); e != nil || !a.Is4() || a.String() != x.Area {
				v.invalid(q+".area", "expected a canonical dotted-quad OSPF area")
			}
			if x.NetworkType != "" && x.NetworkType != "BROADCAST" && x.NetworkType != "POINT_TO_POINT" {
				v.invalid(q+".network_type", "expected BROADCAST or POINT_TO_POINT")
			}
			hello, dead := x.HelloSeconds, x.DeadSeconds
			if hello == 0 {
				hello = 10
			}
			if dead == 0 {
				dead = 40
			}
			if hello > 60 {
				v.invalid(q+".hello_seconds", "expected 1..60")
			}
			if dead > 240 || uint32(dead) < 3*uint32(hello) {
				v.invalid(q+".dead_seconds", "expected at most 240 and at least three hello intervals")
			}
			if x.AuthSecretRef != "" {
				if !secretID.MatchString(x.AuthSecretRef) || x.AuthKeyID == 0 {
					v.invalid(q+".auth_secret_ref", "requires an opaque name@version reference and key ID 1..255")
				}
			} else if x.AuthKeyID != 0 {
				v.invalid(q+".auth_key_id", "key ID requires an authentication secret reference")
			}
			if x.BFDProfileID != "" && (!r.BFD.Enabled || !profiles[x.BFDProfileID] || passive) {
				v.invalid(q+".bfd_profile_id", "requires enabled BFD, an existing profile and an active interface")
			}
			if x.BFDProfileID != "" {
				// OSPF may discover more neighbors than the BFD admission allowlist.
				// Never silently open UDP3784 to an entire learned/connected subnet.
				configured := false
				for _, peer := range r.BFD.Peers {
					configured = configured || peer.InterfaceID == x.InterfaceID
				}
				if r.BGP != nil && r.BGP.Enabled {
					for _, peer := range r.BGP.Neighbors {
						configured = configured || (!peer.Shutdown && peer.BFDProfileID != "" && peer.InterfaceID == x.InterfaceID)
					}
				}
				if !configured {
					v.invalid(q+".bfd_profile_id", "OSPF BFD requires explicit BFD or BGP-BFD peer endpoints on this interface for admission")
				}
			}
		}
		if o.Enabled && active == 0 {
			v.invalid(p+".interfaces", "enabled OSPF requires at least one explicitly non-passive interface")
		}
		v.redistribution(p+".redistribute", o.Redistribute, maps, "CONNECTED", "M1_STATIC", "BGP")
	}
	if b := r.BGP; b != nil {
		p := routingPath + ".bgp"
		min = 0
		if b.Enabled {
			min = 1
		}
		v.count(p+".neighbors", len(b.Neighbors), min, 32)
		if (b.Enabled || b.LocalASN != 0) && (b.LocalASN == 0 || b.LocalASN == ^uint32(0)) {
			v.invalid(p+".local_asn", "expected ASN 1..4294967294")
		}
		if b.MaxPaths > 8 {
			v.invalid(p+".max_paths", "expected 1..8, or 0 for 1")
		}
		ids, tuples := map[string]bool{}, map[string]bool{}
		addresses := map[string]bool{}
		total := uint64(0)
		for j, n := range b.Neighbors {
			q := fmt.Sprintf("%s.neighbors[%d]", p, j)
			v.id(q+".id", n.ID, ids)
			if addresses[n.Address] {
				v.add(q+".address", "M5_UNSUPPORTED_COMBINATION", "one default-VRF BGP process cannot configure the same neighbor address twice")
			}
			addresses[n.Address] = true
			if n.RemoteASN == 0 || n.RemoteASN == ^uint32(0) {
				v.invalid(q+".remote_asn", "expected ASN 1..4294967294")
			}
			i, ok := v.iface(q+".interface_id", n.InterfaceID, r.ZoneID)
			a := v.address(q+".address", n.Address)
			source := v.address(q+".update_source", n.UpdateSource)
			if ok && (!onLink(i, a) || !owns(i, source) || v.local[a]) {
				v.invalid(q, "BGP requires a single-hop remote and an ordinary IPv4 source on its interface")
			}
			key := n.InterfaceID + "/" + n.Address + "/" + n.UpdateSource
			if tuples[key] {
				v.invalid(q, "duplicate neighbor endpoint")
			}
			tuples[key] = true
			if n.AuthSecretRef != "" && !secretID.MatchString(n.AuthSecretRef) {
				v.invalid(q+".auth_secret_ref", "expected an opaque name@version reference")
			}
			if n.BFDProfileID != "" && (!r.BFD.Enabled || !profiles[n.BFDProfileID]) {
				v.ref(q+".bfd_profile_id", "requires enabled BFD and an existing profile")
			}
			if n.AF.Family != "IPV4_UNICAST" {
				v.invalid(q+".address_family.family", "only IPV4_UNICAST is supported")
			}
			if !maps[n.AF.ImportRouteMap] {
				v.ref(q+".address_family.import_route_map", "import route-map is required")
			}
			if !maps[n.AF.ExportRouteMap] {
				v.ref(q+".address_family.export_route_map", "export route-map is required")
			}
			cap := n.AF.MaximumPrefixes
			if cap == 0 {
				cap = 256
			}
			if cap > 4096 {
				v.invalid(q+".address_family.maximum_prefixes", "expected 1..4096, or 0 for 256")
			}
			if n.AF.RetainReceivedRoutes && cap > 1024 {
				v.invalid(q+".address_family.maximum_prefixes", "received-route retention is limited to 1024 per peer")
			}
			if !n.Shutdown {
				total += uint64(cap)
			}
			if n.AF.DefaultOriginate && !maps[n.AF.DefaultRouteMap] {
				v.ref(q+".address_family.default_route_map", "default origination requires a route-map")
			}
		}
		if total > 4096 {
			v.invalid(p+".neighbors", "aggregate enabled neighbor prefix limits exceed 4096")
		}
		v.count(p+".networks", len(b.Networks), 0, 256)
		networks := map[string]bool{}
		for j, s := range b.Networks {
			q := fmt.Sprintf("%s.networks[%d]", p, j)
			prefix := v.prefix(q, s)
			if networks[prefix.String()] {
				v.invalid(q, "duplicate network")
			}
			networks[prefix.String()] = true
			found := false
			for _, i := range c.Interfaces {
				if v.management[i.ZoneID] {
					continue
				}
				for _, a := range i.IPv4Addresses {
					if z, e := netip.ParsePrefix(a); e == nil && z.Masked() == prefix {
						found = true
					}
				}
			}
			for _, route := range c.Routes {
				if route.Enabled {
					if z, e := netip.ParsePrefix(route.DestinationCIDR); e == nil && z.Masked() == prefix {
						if i, ok := v.interfaces[route.InterfaceID]; ok && !v.management[i.ZoneID] {
							found = true
						}
					}
				}
			}
			if !found {
				v.invalid(q, "network must exactly match a non-MGMT connected or enabled M1 static prefix")
			}
		}
		v.redistribution(p+".redistribute", b.Redistribute, maps, "CONNECTED", "M1_STATIC", "OSPF")
	}
	return v.issues
}

func (v *networkValidator) redistribution(path string, values []domain.Redistribution, maps map[string]bool, allowed ...string) {
	v.count(path, len(values), 0, len(allowed))
	seen := map[string]bool{}
	for i, r := range values {
		p := fmt.Sprintf("%s[%d]", path, i)
		ok := false
		for _, s := range allowed {
			ok = ok || s == r.Source
		}
		if !ok || seen[r.Source] {
			v.invalid(p+".source", "unsupported or duplicate redistribution source")
		}
		seen[r.Source] = true
		if !maps[r.RouteMapID] {
			v.ref(p+".route_map_id", "redistribution requires an existing route-map")
		}
	}
}
