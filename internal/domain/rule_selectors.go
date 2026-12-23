package domain

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ZoneNetworks uses only directly configured IPv4 prefixes from this candidate.
func ZoneNetworks(c Config) map[string][]string {
	out := map[string][]string{}
	for _, i := range c.Interfaces {
		for _, raw := range i.IPv4Addresses {
			p, e := netip.ParsePrefix(raw)
			if e == nil && p.Addr().Is4() {
				out[i.ZoneID] = append(out[i.ZoneID], p.Masked().String())
			}
		}
	}
	for id, v := range out {
		slices.Sort(v)
		out[id] = slices.Compact(v)
	}
	return out
}

func SourceRange(raw string) (ServiceSelector, error) {
	s, e := ParseServiceSelector("tcp:" + raw)
	if e != nil || strings.TrimPrefix(s.Canonical(), "tcp:") != raw {
		return ServiceSelector{}, fmt.Errorf("invalid source port %q", raw)
	}
	return s, nil
}
func MatchSource(raw string, port int) bool {
	if raw == "" {
		return true
	}
	s, e := SourceRange(raw)
	return e == nil && port >= int(s.First) && port <= int(s.Last)
}

func (p SecurityPolicy) ValidateSelectors(nets map[string][]string) error {
	if p.SourcePort != "" {
		if _, e := SourceRange(p.SourcePort); e != nil {
			return e
		}
		if len(p.Services) == 0 {
			return fmt.Errorf("source port requires TCP/UDP services")
		}
		for _, v := range p.Services {
			s, e := ParseServiceSelector(v)
			if e != nil || s.AllPorts {
				return fmt.Errorf("source port requires TCP/UDP services")
			}
		}
	}
	for _, side := range []struct {
		id        string
		addresses []string
	}{{p.SourceZoneNet, p.SourceAddresses}, {p.DestinationZoneNet, p.DestinationAddresses}} {
		if side.id == "" {
			continue
		}
		actual := slices.Clone(side.addresses)
		slices.Sort(actual)
		if len(nets[side.id]) == 0 || !slices.Equal(actual, nets[side.id]) {
			return fmt.Errorf("zone net %s unresolved or changed; review current subnets", strconv.Quote(side.id))
		}
	}
	return nil
}
