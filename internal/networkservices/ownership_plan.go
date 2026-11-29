package networkservices

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

func ConfigDigest(c domain.Config) string {
	raw, e := json.Marshal(c)
	if e != nil {
		return ""
	}
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// ValidateOwnershipPlan is shared by the private WAL and the mutation hook.
// Neither a protocol number nor a new Candidate is evidence of an old route.
func ValidateOwnershipPlan(p OwnershipPlan) error {
	fail := func() error { return errors.New("M5_RECOVERY_REQUIRED: invalid route ownership plan") }
	if p.Schema != 1 || (p.PreviousGeneration == 0 && p.PreviousManaged) || p.TargetGeneration <= p.PreviousGeneration || !validDigest(p.PreviousDigest) || !validDigest(p.TargetDigest) || len(p.Previous) > 256 || len(p.Target) > 256 || len(p.Reserved) > 256 {
		return fail()
	}
	for _, set := range []struct {
		claims     []resources.RouteClaim
		generation uint64
		reserved   bool
	}{{p.Previous, p.PreviousGeneration, false}, {p.Target, p.TargetGeneration, false}, {p.Reserved, p.TargetGeneration, true}} {
		keys, ids := map[resources.RouteKey]bool{}, map[string]bool{}
		for _, c := range set.claims {
			q, e := netip.ParsePrefix(c.Key.Prefix)
			if e != nil || !q.Addr().Is4() || q.Masked().String() != c.Key.Prefix || c.Key.Family != 4 || c.Key.Table != 254 || c.Key.Type != 1 || c.Key.IfIndex <= 0 || c.RouteID == "" || c.Owner != resources.SentinelManaged || c.Generation != set.generation || (c.Protocol != 3 && c.Protocol != 4 && c.Protocol != resources.StaticRouteProtocol) || (set.reserved && c.Protocol != resources.StaticRouteProtocol) || keys[c.Key] || (!set.reserved && ids[c.RouteID]) {
				return fail()
			}
			if c.Key.Gateway != "" {
				a, e := netip.ParseAddr(c.Key.Gateway)
				if e != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" {
					return fail()
				}
			}
			keys[c.Key], ids[c.RouteID] = true, true
		}
	}
	union := map[resources.RouteKey]bool{}
	for _, c := range append(slices.Clone(p.Previous), p.Target...) {
		union[c.Key] = true
	}
	if len(union) != len(p.Reserved) {
		return fail()
	}
	for _, c := range p.Reserved {
		if !union[c.Key] {
			return fail()
		}
	}
	return nil
}

func validDigest(s string) bool {
	raw, e := hex.DecodeString(s)
	return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func ValidateOwnershipTransition(p OwnershipPlan, old, target domain.Config, previousGeneration, targetGeneration uint64) error {
	if e := ValidateOwnershipPlan(p); e != nil {
		return e
	}
	fail := func() error { return errors.New("M5_RECOVERY_REQUIRED: route proof/config mismatch") }
	if p.PreviousGeneration != previousGeneration || p.TargetGeneration != targetGeneration || p.PreviousDigest != ConfigDigest(old) || p.TargetDigest != ConfigDigest(target) || p.PreviousManaged != domain.UsesNetworkServices(old) || p.TargetManaged != domain.UsesNetworkServices(target) {
		return fail()
	}
	for _, entry := range []struct {
		config domain.Config
		claims []resources.RouteClaim
		target bool
	}{{old, p.Previous, false}, {target, p.Target, true}} {
		byID := map[string]resources.RouteClaim{}
		for _, c := range entry.claims {
			byID[c.RouteID] = c
		}
		count := 0
		for _, r := range entry.config.Routes {
			if !r.Enabled {
				continue
			}
			q, e := netip.ParsePrefix(r.DestinationCIDR)
			if e != nil {
				return fail()
			}
			if !q.Addr().Is4() {
				continue
			}
			count++
			c, ok := byID[r.ID]
			if !ok || c.Key.Prefix != q.Masked().String() || c.Key.Gateway != r.Gateway || r.Metric < 0 || uint64(r.Metric) != uint64(c.Key.Metric) || r.InterfaceID == "" {
				return fail()
			}
			if domain.UsesNetworkServices(entry.config) && c.Protocol != resources.StaticRouteProtocol {
				return fail()
			}
			if !domain.UsesNetworkServices(entry.config) && (c.Protocol == resources.StaticRouteProtocol || entry.target && c.Protocol != 3) {
				return fail()
			}
		}
		if count != len(entry.claims) {
			return fail()
		}
	}
	return nil
}
