package config

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/domain"
)

func ValidateRoutePolicy(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	if c.NetworkServices == nil || c.NetworkServices.Routing == nil {
		return nil
	}
	r := c.NetworkServices.Routing
	p := routingPath + ".policy"
	v.count(p+".prefix_lists", len(r.Policy.PrefixLists), 0, 64)
	v.count(p+".route_maps", len(r.Policy.RouteMaps), 0, 64)
	pls, maps := map[string]bool{}, map[string]bool{}
	for i, l := range r.Policy.PrefixLists {
		q := fmt.Sprintf("%s.prefix_lists[%d]", p, i)
		v.id(q+".id", l.ID, pls)
		v.count(q+".entries", len(l.Entries), 1, 128)
		seq := map[uint32]bool{}
		for j, e := range l.Entries {
			a := fmt.Sprintf("%s.entries[%d]", q, j)
			if e.Sequence == 0 || e.Sequence > 65535 || seq[e.Sequence] {
				v.invalid(a+".sequence", "expected unique sequence 1..65535")
			}
			seq[e.Sequence] = true
			if e.Action != "PERMIT" && e.Action != "DENY" {
				v.invalid(a+".action", "expected PERMIT or DENY")
			}
			prefix := v.prefix(a+".prefix", e.Prefix)
			if !prefix.IsValid() {
				continue
			}
			min, max := uint8(prefix.Bits()), uint8(prefix.Bits())
			if e.MinLength != nil {
				min = *e.MinLength
				max = 32
			}
			if e.MaxLength != nil {
				max = *e.MaxLength
			}
			if min < uint8(prefix.Bits()) || min > max || max > 32 {
				v.invalid(a, "prefix lengths must satisfy prefix length <= min <= max <= 32")
			}
		}
	}
	// A route-map may be reused only where all of its setters are meaningful.
	uses := map[string][]string{}
	if b := r.BGP; b != nil {
		for _, n := range b.Neighbors {
			uses[n.AF.ImportRouteMap] = append(uses[n.AF.ImportRouteMap], "BGP_IMPORT")
			uses[n.AF.ExportRouteMap] = append(uses[n.AF.ExportRouteMap], "BGP_EXPORT")
			if n.AF.DefaultOriginate {
				uses[n.AF.DefaultRouteMap] = append(uses[n.AF.DefaultRouteMap], "BGP_EXPORT")
			}
		}
		for _, x := range b.Redistribute {
			uses[x.RouteMapID] = append(uses[x.RouteMapID], "BGP_EXPORT")
		}
	}
	if o := r.OSPF; o != nil {
		if o.DefaultOriginate {
			uses[o.DefaultRouteMap] = append(uses[o.DefaultRouteMap], "OSPF")
		}
		for _, x := range o.Redistribute {
			uses[x.RouteMapID] = append(uses[x.RouteMapID], "OSPF")
		}
	}
	for i, m := range r.Policy.RouteMaps {
		q := fmt.Sprintf("%s.route_maps[%d]", p, i)
		v.id(q+".id", m.ID, maps)
		v.count(q+".entries", len(m.Entries), 1, 128)
		seq := map[uint32]bool{}
		last := uint32(0)
		for _, e := range m.Entries {
			if e.Sequence > last {
				last = e.Sequence
			}
		}
		for j, e := range m.Entries {
			a := fmt.Sprintf("%s.entries[%d]", q, j)
			if e.Sequence == 0 || e.Sequence > 65535 || seq[e.Sequence] {
				v.invalid(a+".sequence", "expected unique sequence 1..65535")
			}
			seq[e.Sequence] = true
			if e.Action != "PERMIT" && e.Action != "DENY" {
				v.invalid(a+".action", "expected PERMIT or DENY")
			}
			if e.PrefixListID == "" {
				if e.Action != "DENY" || e.Sequence != last {
					v.invalid(a+".prefix_list_id", "only a final explicit DENY may omit its prefix-list")
				}
			} else if !pls[e.PrefixListID] {
				v.ref(a+".prefix_list_id", "unknown prefix-list")
			}
			if e.PrependLocalAS > 3 {
				v.invalid(a+".prepend_local_as", "expected 0..3")
			}
			if e.Action == "DENY" && (e.LocalPreference != nil || e.MED != nil || e.PrependLocalAS != 0) {
				v.invalid(a, "DENY entries cannot set BGP attributes")
			}
			for _, use := range uses[m.ID] {
				if (e.LocalPreference != nil && use != "BGP_IMPORT") || (e.MED != nil && use == "OSPF") || (e.PrependLocalAS != 0 && use != "BGP_EXPORT") {
					v.invalid(a, "BGP attribute setter is invalid for a route-map consumer")
					break
				}
			}
		}
	}
	return v.issues
}
