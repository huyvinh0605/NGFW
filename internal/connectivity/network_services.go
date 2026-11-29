package connectivity

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"net/netip"
)

// ConfiguredRoutingPrefixes is pure: only explicit administrator-approved
// reachable prefixes can extend inference. No live RIB, FIB or learned peer
// data can create a security zone. The map remains private compiler metadata.
func ConfiguredRoutingPrefixes(c domain.Config) (map[string][]netip.Prefix, error) {
	if !domain.UsesNetworkServices(c) || c.NetworkServices.Routing == nil || !c.NetworkServices.Routing.Enabled {
		return nil, nil
	}
	if issues := config.ValidateNetworkServices(c); len(issues) > 0 {
		return nil, fmt.Errorf("M5_FIELD_INVALID: invalid routed zone intent")
	}
	r := c.NetworkServices.Routing
	out := map[string][]netip.Prefix{r.ZoneID: {}}
	for _, raw := range r.ReachablePrefixes {
		p, e := netip.ParsePrefix(raw)
		if e != nil {
			return nil, e
		}
		out[r.ZoneID] = append(out[r.ZoneID], p.Masked())
	}
	return out, nil
}
