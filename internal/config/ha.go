package config

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/domain"
	"net/netip"
)

func ValidateHA(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	if c.NetworkServices == nil || c.NetworkServices.HA == nil {
		return nil
	}
	h := c.NetworkServices.HA
	p := "network_services.ha"
	min := 0
	if h.Enabled {
		min = 1
	}
	v.count(p+".groups", len(h.Groups), min, 8)
	v.count(p+".sync_groups", len(h.SyncGroups), 0, 4)
	ids, vrids, vips := map[string]bool{}, map[string]bool{}, map[netip.Addr]bool{}
	groups := map[string]domain.VRRPGroup{}
	for j, g := range h.Groups {
		q := fmt.Sprintf("%s.groups[%d]", p, j)
		v.id(q+".id", g.ID, ids)
		groups[g.ID] = g
		i, ok := v.iface(q+".interface_id", g.InterfaceID, "")
		key := fmt.Sprintf("%s/%d", g.InterfaceID, g.VRID)
		if g.VRID == 0 || vrids[key] {
			v.invalid(q+".vrid", "expected unique interface/VRID 1..255")
		}
		vrids[key] = true
		local := v.address(q+".local_address", g.LocalAddress)
		if ok && !owns(i, local) {
			v.invalid(q+".local_address", "source must be an ordinary IPv4 address assigned to the group interface")
		}
		v.count(q+".addresses", len(g.Addresses), 1, 8)
		for k, s := range g.Addresses {
			a := fmt.Sprintf("%s.addresses[%d]", q, k)
			prefix, e := netip.ParsePrefix(s)
			if e != nil || !prefix.Addr().Is4() || prefix.String() != s {
				v.invalid(a, "expected a canonical IPv4 host/prefix length")
				continue
			}
			ip := prefix.Addr()
			if _, valid := ipv4(ip.String()); !valid {
				v.invalid(a, "VIP must be unicast")
			}
			if v.local[ip] || vips[ip] {
				v.conflict(a, "VIP overlaps an ordinary address or another group")
			}
			vips[ip] = true
			connected := false
			for _, s := range i.IPv4Addresses {
				if x, e := netip.ParsePrefix(s); e == nil && x.Masked() == prefix.Masked() && x.Bits() == prefix.Bits() && onLink(i, ip) {
					connected = true
				}
			}
			if ok && !connected {
				v.invalid(a, "VIP must use a connected prefix of the group interface")
			}
			for _, r := range c.Routes {
				if r.Enabled && r.Gateway == ip.String() {
					v.conflict(a, "VIP cannot be a configured static route next hop")
				}
			}
		}
		v.count(q+".peers", len(g.Peers), 1, 3)
		peers := map[netip.Addr]bool{}
		for _, s := range g.Peers {
			ip := v.address(q+".peers", s)
			if peers[ip] || v.local[ip] || (ok && !onLink(i, ip)) {
				v.invalid(q+".peers", "peers must be distinct, connected, remote IPv4 addresses")
			}
			peers[ip] = true
		}
		if g.Priority == 255 {
			v.invalid(q+".priority", "expected 1..254 or 0 for 100")
		}
		if g.AdvertSeconds > 10 {
			v.invalid(q+".advert_seconds", "expected 1..10 or 0 for 1")
		}
		if g.PreemptDelaySeconds > 1000 || (!g.Preempt && g.PreemptDelaySeconds != 0) {
			v.invalid(q+".preempt_delay_seconds", "delay requires preemption and cannot exceed 1000 seconds")
		}
		v.count(q+".track_interfaces", len(g.TrackInterfaces), 0, 32)
		tracks := map[string]bool{}
		for _, id := range g.TrackInterfaces {
			if _, ok := v.interfaces[id]; !ok {
				v.ref(q+".track_interfaces", "unknown tracked interface")
			}
			if tracks[id] {
				v.invalid(q+".track_interfaces", "duplicate tracked interface")
			}
			tracks[id] = true
		}
		v.count(q+".track_subsystems", len(g.TrackSubsystems), 0, 3)
		subs := map[string]bool{}
		for _, s := range g.TrackSubsystems {
			allowed := s == "ENGINE" || (s == "FRR" && c.NetworkServices.Routing != nil && c.NetworkServices.Routing.Enabled) || (s == "HAPROXY" && c.NetworkServices.LoadBalancer != nil && c.NetworkServices.LoadBalancer.Enabled)
			if !allowed || subs[s] {
				v.invalid(q+".track_subsystems", "tracked subsystem must be enabled, supported and unique")
			}
			subs[s] = true
		}
	}
	// A peer is a remote node's ordinary source address, never a floating VIP.
	// Check after collecting every group so forward references cannot hide it.
	for j, g := range h.Groups {
		for _, peer := range g.Peers {
			if ip, e := netip.ParseAddr(peer); e == nil && vips[ip] {
				v.conflict(fmt.Sprintf("%s.groups[%d].peers", p, j), "peer cannot also be a managed VIP")
			}
		}
	}
	syncIDs, membership := map[string]bool{}, map[string]bool{}
	for j, s := range h.SyncGroups {
		q := fmt.Sprintf("%s.sync_groups[%d]", p, j)
		v.id(q+".id", s.ID, syncIDs)
		v.count(q+".members", len(s.Members), 2, 8)
		var first *domain.VRRPGroup
		for _, id := range s.Members {
			g, ok := groups[id]
			if !ok {
				v.ref(q+".members", "unknown VRRP group")
				continue
			}
			if membership[id] {
				v.invalid(q+".members", "group cannot belong to multiple sync groups")
			}
			membership[id] = true
			if first == nil {
				copy := g
				first = &copy
			} else if effectivePriority(first.Priority) != effectivePriority(g.Priority) || first.Preempt != g.Preempt || first.PreemptDelaySeconds != g.PreemptDelaySeconds || effectiveAdvert(first.AdvertSeconds) != effectiveAdvert(g.AdvertSeconds) || !sameStrings(domain.VRRPDependencies(*first), domain.VRRPDependencies(g)) {
				v.invalid(q+".members", "sync members require equal effective priority, compatible preemption, advert interval and subsystem dependencies")
			}
		}
	}
	return v.issues
}

func effectivePriority(n uint8) uint8 {
	if n == 0 {
		return 100
	}
	return n
}
func effectiveAdvert(n uint8) uint8 {
	if n == 0 {
		return 1
	}
	return n
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	s := map[string]bool{}
	for _, v := range a {
		s[v] = true
	}
	for _, v := range b {
		if !s[v] {
			return false
		}
	}
	return true
}
