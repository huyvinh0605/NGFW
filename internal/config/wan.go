package config

import (
	"fmt"

	"github.com/kltngfw/ngfw/internal/domain"
)

func ValidateWAN(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	if c.NetworkServices == nil || c.NetworkServices.WAN == nil {
		return nil
	}
	w := c.NetworkServices.WAN
	p := "network_services.wan"
	if w.Mode != "" && w.Mode != "FRR_FAILOVER" && w.Mode != "FRR_ECMP" {
		v.invalid(p+".mode", "expected FRR_FAILOVER or FRR_ECMP")
	}
	min := 0
	if w.Enabled {
		min = 2
		if w.Mode == "" {
			v.invalid(p+".mode", "WAN mode is required")
		}
	}
	v.count(p+".paths", len(w.Paths), min, 4)
	min = 0
	if w.Enabled {
		min = 1
	}
	v.count(p+".prefixes", len(w.Prefixes), min, 32)
	r := c.NetworkServices.Routing
	neighbors := map[string]domain.BGPNeighbor{}
	if r != nil && r.BGP != nil {
		for _, n := range r.BGP.Neighbors {
			neighbors[n.ID] = n
		}
	}
	if w.Enabled && (r == nil || !r.Enabled || r.BGP == nil || !r.BGP.Enabled || !r.BFD.Enabled) {
		v.invalid(p, "WAN requires enabled routing, BGP and BFD")
	}
	if w.Enabled && w.Mode == "FRR_ECMP" && r != nil && r.BGP != nil && r.BGP.MaxPaths < 2 {
		v.invalid("network_services.routing.bgp.max_paths", "FRR_ECMP requires at least two BGP paths; zero defaults to one")
	}
	if w.Enabled && w.Mode == "FRR_FAILOVER" && r != nil && r.BGP != nil && r.BGP.MaxPaths > 1 {
		v.invalid("network_services.routing.bgp.max_paths", "FRR_FAILOVER requires a single BGP path; zero defaults to one")
	}
	ids, interfaces, peerIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for j, x := range w.Paths {
		q := fmt.Sprintf("%s.paths[%d]", p, j)
		v.id(q+".id", x.ID, ids)
		if interfaces[x.InterfaceID] || peerIDs[x.NeighborID] {
			v.invalid(q, "paths require distinct interfaces and BGP neighbors")
		}
		interfaces[x.InterfaceID] = true
		peerIDs[x.NeighborID] = true
		n, ok := neighbors[x.NeighborID]
		if !ok {
			v.ref(q+".neighbor_id", "unknown BGP neighbor")
		} else if n.Shutdown || n.InterfaceID != x.InterfaceID || n.BFDProfileID == "" {
			v.invalid(q, "path requires an active BFD-enabled neighbor on its interface")
		}
	}
	seen := map[string]bool{}
	for j, s := range w.Prefixes {
		q := fmt.Sprintf("%s.prefixes[%d]", p, j)
		prefix := v.prefix(q, s)
		if seen[s] {
			v.invalid(q, "duplicate monitored prefix")
		}
		seen[s] = true
		found := false
		if r != nil {
			for _, s := range r.ReachablePrefixes {
				z := v.prefix(q, s)
				found = found || (z.IsValid() && prefix.IsValid() && z.Bits() <= prefix.Bits() && z.Contains(prefix.Addr()))
			}
		}
		if !found {
			v.invalid(q, "monitored prefix must be within configured reachable prefixes")
		}
		if !w.Enabled || !c.NetworkServices.Enabled {
			continue
		}
		for _, route := range c.Routes {
			if route.Enabled && route.DestinationCIDR == s {
				v.conflict(q, "monitored prefix conflicts with an enabled M1 static route")
			}
		}
		for _, nat := range c.NATRules {
			if !nat.Enabled {
				continue
			}
			for _, s := range []string{nat.SourceNetwork, nat.DestinationNetwork} {
				if s == "" {
					v.conflict(q, "WAN monitored prefix overlaps unrestricted NAT")
					continue
				}
				z := v.prefix(q, s)
				if prefix.IsValid() && z.IsValid() && prefix.Overlaps(z) {
					v.conflict(q, "WAN monitored prefix overlaps NAT scope")
				}
			}
		}
	}
	v.count(p+".health_checks", len(w.HealthChecks), 0, 4)
	checks := map[string]bool{}
	for j, x := range w.HealthChecks {
		q := fmt.Sprintf("%s.health_checks[%d]", p, j)
		if !ids[x.PathID] {
			v.ref(q+".path_id", "unknown WAN path")
		}
		if checks[x.PathID] {
			v.invalid(q+".path_id", "only one health check per path is supported")
		}
		checks[x.PathID] = true
		a := v.address(q+".address", x.Address)
		inside := false
		for _, s := range w.Prefixes {
			prefix := v.prefix(q, s)
			inside = inside || (prefix.IsValid() && prefix.Contains(a))
		}
		if !inside {
			v.invalid(q+".address", "probe must be within a monitored prefix")
		}
		if x.Port == 0 {
			v.invalid(q+".port", "expected 1..65535")
		}
		interval, timeout := x.IntervalMS, x.TimeoutMS
		if interval == 0 {
			interval = 3000
		}
		if timeout == 0 {
			timeout = 1000
		}
		if interval < 1000 || interval > 60000 || timeout < 100 || timeout > 5000 || timeout >= interval {
			v.invalid(q, "probe timing requires interval 1000..60000 and timeout 100..5000 below interval")
		}
		if x.Rise > 10 || x.Fall > 10 {
			v.invalid(q, "rise/fall must be 1..10 or 0 for defaults")
		}
	}
	return v.issues
}
