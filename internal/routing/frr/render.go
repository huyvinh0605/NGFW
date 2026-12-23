// Package frr translates bounded SENTINEL intent into FRR 8.4 configuration.
package frr

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

type RenderBindings struct {
	Auth map[string][]byte `json:"-"`
}
type renderer struct {
	bytes.Buffer
	c          domain.Config
	r          *domain.RoutingConfig
	interfaces map[string]domain.Interface
	auth       map[string][]byte
	err        error
}

func (r *renderer) line(format string, args ...any) { fmt.Fprintf(&r.Buffer, format+"\n", args...) }
func number[T ~uint8 | ~uint16 | ~uint32](n, d T) T {
	if n == 0 {
		return d
	}
	return n
}
func Render(c domain.Config, b RenderBindings) ([]byte, error) {
	if issues := (config.Validator{}).Validate(c); len(issues) > 0 {
		return nil, errors.New("M5_FIELD_INVALID: invalid FRR intent")
	}
	r := &renderer{c: c, interfaces: map[string]domain.Interface{}, auth: b.Auth}
	for _, i := range c.Interfaces {
		r.interfaces[i.ID] = i
	}
	r.line("frr defaults traditional")
	r.line("service integrated-vtysh-config")
	r.line("!")
	if !domain.UsesNetworkServices(c) || c.NetworkServices.Routing == nil || !c.NetworkServices.Routing.Enabled {
		r.line("end")
		return r.Bytes(), nil
	}
	r.r = domain.CloneRoutingConfig(c.NetworkServices.Routing)
	r.policy()
	if r.r.BFD.Enabled {
		r.bfd()
	}
	if r.r.OSPF != nil && r.r.OSPF.Enabled {
		r.ospf()
	}
	if r.r.BGP != nil && r.r.BGP.Enabled {
		r.bgp()
	}
	r.line("end")
	if r.err != nil {
		return nil, r.err
	}
	if r.Len() > 2<<20 {
		return nil, errors.New("M5_OUTPUT_LIMIT: rendered FRR configuration")
	}
	return bytes.Clone(r.Bytes()), nil
}
func (r *renderer) key(ref string, max int) string {
	b := r.auth[ref]
	if len(b) == 0 || len(b) > max {
		r.err = errors.New("M5_SECRET_UNAVAILABLE")
		return ""
	}
	for _, v := range b {
		if v < 33 || v > 126 || strings.ContainsRune("\"'\\!#", rune(v)) {
			r.err = errors.New("M5_SECRET_UNAVAILABLE")
			return ""
		}
	}
	return string(b)
}
func (r *renderer) prefixList(name string, prefixes []string, descendants bool) {
	sort.Strings(prefixes)
	prefixes = slices.Compact(prefixes)
	for j, p := range prefixes {
		suffix := ""
		if descendants {
			q, _ := netip.ParsePrefix(p)
			if q.Bits() < 32 {
				suffix = " le 32"
			}
		}
		r.line("ip prefix-list %s seq %d permit %s%s", name, (j+1)*10, p, suffix)
	}
	if len(prefixes) == 0 {
		r.line("ip prefix-list %s seq 10 deny 0.0.0.0/0 le 32", name)
	}
}
func (r *renderer) policy() {
	protected := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}
	connected, kernel := []string{}, []string{}
	management := []string{}
	for _, i := range r.c.Interfaces {
		for _, s := range i.IPv4Addresses {
			p, e := netip.ParsePrefix(s)
			if e != nil {
				continue
			}
			protected = append(protected, p.Masked().String())
			if i.Mode == domain.InterfaceManagement || strings.EqualFold(i.ZoneID, "mgmt") {
				management = append(management, p.Masked().String())
			}
			if i.Mode != domain.InterfaceManagement && !strings.EqualFold(i.ZoneID, "mgmt") {
				connected = append(connected, p.Masked().String())
			}
		}
	}
	r.prefixList("ngfw_protected", protected, true)
	r.prefixList("ngfw_mgmt", management, true)
	for _, x := range r.c.Routes {
		if !x.Enabled {
			continue
		}
		p, e := netip.ParsePrefix(x.DestinationCIDR)
		if e != nil || !p.Addr().Is4() {
			continue
		}
		i, ok := r.interfaces[x.InterfaceID]
		if ok && i.Mode != domain.InterfaceManagement && !strings.EqualFold(i.ZoneID, "mgmt") {
			kernel = append(kernel, p.Masked().String())
		}
	}
	// Static reservations are exact prefixes, including an exact /0. They must
	// not suppress all more-specific dynamic routes under a static default.
	r.prefixList("ngfw_reserved", staticPrefixes(r.c), false)
	r.prefixList("ngfw_reachable", slices.Clone(r.r.ReachablePrefixes), true)
	r.prefixList("ngfw_connected", connected, false)
	r.prefixList("ngfw_m1_static", kernel, false)
	exports := append(slices.Clone(connected), kernel...)
	if r.r.BGP != nil {
		for _, x := range r.r.BGP.Redistribute {
			if x.Source == "OSPF" {
				exports = append(exports, r.r.ReachablePrefixes...)
			}
		}
		for _, n := range r.r.BGP.Neighbors {
			if n.AF.DefaultOriginate {
				exports = append(exports, "0.0.0.0/0")
			}
		}
	}
	r.prefixList("ngfw_export", exports, false)
	for _, protocol := range []string{"ospf", "bgp"} {
		r.line("ip protocol %s route-map ngfw_fib", protocol)
	}
	r.line("zebra route-map delay-timer 0")
	r.line("route-map ngfw_fib deny 10")
	r.line(" match ip address prefix-list ngfw_protected")
	r.line("exit")
	r.line("route-map ngfw_fib deny 20")
	r.line(" match ip address prefix-list ngfw_reserved")
	r.line("exit")
	r.line("route-map ngfw_fib permit 30")
	r.line(" match ip address prefix-list ngfw_reachable")
	r.line("exit")
	pls := slices.Clone(r.r.Policy.PrefixLists)
	sort.Slice(pls, func(i, j int) bool { return pls[i].ID < pls[j].ID })
	for _, p := range pls {
		sort.Slice(p.Entries, func(i, j int) bool { return p.Entries[i].Sequence < p.Entries[j].Sequence })
		for _, e := range p.Entries {
			suffix := ""
			prefix, _ := netip.ParsePrefix(e.Prefix)
			min, max := uint8(prefix.Bits()), uint8(prefix.Bits())
			if e.MinLength != nil {
				min = *e.MinLength
				max = 32
			}
			if e.MaxLength != nil {
				max = *e.MaxLength
			}
			if min > uint8(prefix.Bits()) {
				suffix += fmt.Sprintf(" ge %d", min)
			}
			if max > uint8(prefix.Bits()) {
				suffix += fmt.Sprintf(" le %d", max)
			}
			r.line("ip prefix-list u_%s seq %d %s %s%s", p.ID, e.Sequence, strings.ToLower(e.Action), e.Prefix, suffix)
		}
	}
	maps := slices.Clone(r.r.Policy.RouteMaps)
	sort.Slice(maps, func(i, j int) bool { return maps[i].ID < maps[j].ID })
	for _, m := range maps {
		sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Sequence < m.Entries[j].Sequence })
		for _, e := range m.Entries {
			r.line("route-map u_%s %s %d", m.ID, strings.ToLower(e.Action), e.Sequence)
			if e.PrefixListID != "" {
				r.line(" match ip address prefix-list u_%s", e.PrefixListID)
			}
			if e.LocalPreference != nil {
				r.line(" set local-preference %d", *e.LocalPreference)
			}
			if e.MED != nil {
				r.line(" set metric %d", *e.MED)
			}
			if e.PrependLocalAS > 0 && r.r.BGP != nil {
				asns := []string{}
				for j := uint8(0); j < e.PrependLocalAS; j++ {
					asns = append(asns, fmt.Sprint(r.r.BGP.LocalASN))
				}
				r.line(" set as-path prepend %s", strings.Join(asns, " "))
			}
			r.line("exit")
		}
	}
}
func staticPrefixes(c domain.Config) []string {
	var out []string
	for _, x := range c.Routes {
		if x.Enabled {
			if p, e := netip.ParsePrefix(x.DestinationCIDR); e == nil && p.Addr().Is4() {
				out = append(out, p.Masked().String())
			}
		}
	}
	return out
}

// Generated wrappers implement intersection, not the union of two permit maps.
// A matching guard must pass AND the called user map must return permit.
func (r *renderer) wrapper(name, list, user string, denyProtected bool) {
	if !denyProtected {
		r.line("route-map %s deny 5", name)
		r.line(" match ip address prefix-list ngfw_mgmt")
		r.line("exit")
	}
	if denyProtected {
		r.line("route-map %s deny 10", name)
		r.line(" match ip address prefix-list ngfw_protected")
		r.line("exit")
		r.line("route-map %s deny 20", name)
		r.line(" match ip address prefix-list ngfw_reserved")
		r.line("exit")
	}
	r.line("route-map %s permit 30", name)
	r.line(" match ip address prefix-list %s", list)
	r.line(" call u_%s", user)
	r.line("exit")
}
func (r *renderer) redistribute(prefix string, values []domain.Redistribution) {
	for _, x := range values {
		source, list := strings.ToLower(x.Source), "ngfw_reachable"
		switch x.Source {
		case "CONNECTED":
			list = "ngfw_connected"
		case "M1_STATIC":
			source = "kernel"
			list = "ngfw_m1_static"
		}
		name := "ngfw_red_" + prefix + "_" + source
		r.wrapper(name, list, x.RouteMapID, x.Source == "OSPF" || x.Source == "BGP")
	}
}
func (r *renderer) bfd() {
	r.line("bfd")
	profiles := slices.Clone(r.r.BFD.Profiles)
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })
	for _, p := range profiles {
		r.line(" profile %s", p.ID)
		if p.TransmitMS != 0 && p.TransmitMS != 300 {
			r.line("  transmit-interval %d", p.TransmitMS)
		}
		if p.ReceiveMS != 0 && p.ReceiveMS != 300 {
			r.line("  receive-interval %d", p.ReceiveMS)
		}
		if p.Multiplier != 0 && p.Multiplier != 3 {
			r.line("  detect-multiplier %d", p.Multiplier)
		}
		r.line(" exit")
	}
	peers := slices.Clone(r.r.BFD.Peers)
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
	for _, p := range peers {
		r.line(" peer %s local-address %s interface %s", p.Address, p.LocalAddress, r.interfaces[p.InterfaceID].SystemName)
		r.line("  profile %s", p.ProfileID)
		r.line(" exit")
	}
	r.line("exit")
}
func (r *renderer) ospf() {
	o := r.r.OSPF
	r.redistribute("ospf", o.Redistribute)
	items := slices.Clone(o.Interfaces)
	sort.Slice(items, func(i, j int) bool { return items[i].InterfaceID < items[j].InterfaceID })
	for _, i := range items {
		r.line("interface %s", r.interfaces[i.InterfaceID].SystemName)
		r.line(" ip ospf area %s", i.Area)
		r.line(" ip ospf cost %d", number(i.Cost, 10))
		if i.HelloSeconds != 0 && i.HelloSeconds != 10 {
			r.line(" ip ospf hello-interval %d", i.HelloSeconds)
		}
		r.line(" ip ospf dead-interval %d", number(i.DeadSeconds, 40))
		network := i.NetworkType
		if network == "" {
			network = "BROADCAST"
		}
		if network != "BROADCAST" {
			r.line(" ip ospf network %s", strings.ReplaceAll(strings.ToLower(network), "_", "-"))
		}
		if i.Passive != nil && !*i.Passive {
			r.line(" no ip ospf passive")
		} else {
			r.line(" ip ospf passive")
		}
		if i.AuthSecretRef != "" {
			r.line(" ip ospf authentication message-digest")
			r.line(" ip ospf message-digest-key %d md5 %s", i.AuthKeyID, r.key(i.AuthSecretRef, 16))
		}
		if i.BFDProfileID != "" {
			r.line(" ip ospf bfd")
			r.line(" ip ospf bfd profile %s", i.BFDProfileID)
		}
		r.line("exit")
	}
	r.line("router ospf")
	r.line(" ospf router-id %s", r.r.RouterID)
	r.line(" passive-interface default")
	r.line(" maximum-paths %d", number(o.MaxPaths, 1))
	for _, x := range o.Redistribute {
		source := strings.ToLower(x.Source)
		if x.Source == "M1_STATIC" {
			source = "kernel"
		}
		r.line(" redistribute %s route-map ngfw_red_ospf_%s", source, source)
	}
	if o.DefaultOriginate {
		r.line(" default-information originate route-map u_%s", o.DefaultRouteMap)
	}
	r.line("exit")
}
func (r *renderer) bgp() {
	b := r.r.BGP
	r.redistribute("bgp", b.Redistribute)
	neighbors := slices.Clone(b.Neighbors)
	sort.Slice(neighbors, func(i, j int) bool { return neighbors[i].ID < neighbors[j].ID })
	for _, n := range neighbors {
		r.wrapper("ngfw_in_"+n.ID, "ngfw_reachable", n.AF.ImportRouteMap, true)
		r.wrapper("ngfw_out_"+n.ID, "ngfw_export", n.AF.ExportRouteMap, false)
	}
	r.line("router bgp %d", b.LocalASN)
	r.line(" bgp router-id %s", r.r.RouterID)
	r.line(" no bgp default ipv4-unicast")
	// traditional 8.4.4 defaults to ebgp-requires-policy; it is omitted by
	// show running-config. Emitting the default creates a perpetual reload delta.
	for _, n := range neighbors {
		r.line(" neighbor %s remote-as %d", n.Address, n.RemoteASN)
		r.line(" neighbor %s update-source %s", n.Address, n.UpdateSource)
		if n.Shutdown {
			r.line(" neighbor %s shutdown", n.Address)
		}
		if n.AuthSecretRef != "" {
			r.line(" neighbor %s password %s", n.Address, r.key(n.AuthSecretRef, 80))
		}
		if n.BFDProfileID != "" {
			r.line(" neighbor %s bfd", n.Address)
			r.line(" neighbor %s bfd profile %s", n.Address, n.BFDProfileID)
		}
	}
	r.line(" address-family ipv4 unicast")
	for _, n := range neighbors {
		r.line("  neighbor %s activate", n.Address)
		r.line("  neighbor %s route-map ngfw_in_%s in", n.Address, n.ID)
		r.line("  neighbor %s route-map ngfw_out_%s out", n.Address, n.ID)
		limitMode := ""
		if n.AF.RetainReceivedRoutes {
			r.line("  neighbor %s soft-reconfiguration inbound", n.Address)
			// The retained Adj-RIB-In also contains routes rejected by policy.
			// Bound that memory using FRR's all-received-prefix counter.
			limitMode = " force"
		}
		r.line("  neighbor %s maximum-prefix %d%s", n.Address, number(n.AF.MaximumPrefixes, 256), limitMode)
		if n.AF.DefaultOriginate {
			r.line("  neighbor %s default-originate route-map u_%s", n.Address, n.AF.DefaultRouteMap)
		}
	}
	for _, s := range sorted(b.Networks) {
		r.line("  network %s", s)
	}
	for _, x := range b.Redistribute {
		source := strings.ToLower(x.Source)
		if x.Source == "M1_STATIC" {
			source = "kernel"
		}
		r.line("  redistribute %s route-map ngfw_red_bgp_%s", source, source)
	}
	r.line("  maximum-paths %d", number(b.MaxPaths, 1))
	r.line("  maximum-paths ibgp %d", number(b.MaxPaths, 1))
	r.line(" exit-address-family")
	r.line("exit")
}
func sorted(s []string) []string { out := slices.Clone(s); sort.Strings(out); return out }
