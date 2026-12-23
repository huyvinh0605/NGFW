package ownership

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

func protectLinks(old, target domain.Config, s resources.KernelSnapshot, p ns.OwnershipPlan, mutating bool) error {
	indices := linkIndices(s)
	previous, next := map[string]domain.Interface{}, map[string]domain.Interface{}
	byName := map[string]resources.Link{}
	for _, l := range s.Links {
		byName[l.Name] = l
	}
	for _, i := range old.Interfaces {
		previous[i.SystemName] = i
	}
	for _, i := range target.Interfaces {
		next[i.SystemName] = i
	}
	knownAddresses := map[resources.Address]bool{}
	previousAddresses := map[resources.Address]bool{}
	for _, i := range old.Interfaces {
		for _, raw := range append(slices.Clone(i.IPv4Addresses), i.IPv6Addresses...) {
			a, e := netip.ParsePrefix(raw)
			if e != nil {
				return conflict("invalid previous address")
			}
			previousAddresses[resources.Address{IfIndex: indices[i.SystemName], Prefix: a.String()}] = true
		}
	}
	for _, i := range append(slices.Clone(old.Interfaces), target.Interfaces...) {
		for _, raw := range append(slices.Clone(i.IPv4Addresses), i.IPv6Addresses...) {
			a, e := netip.ParsePrefix(raw)
			if e != nil {
				return conflict("invalid configured address")
			}
			knownAddresses[resources.Address{IfIndex: indices[i.SystemName], Prefix: a.String()}] = true
		}
	}
	// The previous HA intent has already been bound to the accepted/published
	// generation. Prepare may plan around its exact VIPs. A mutating plan must
	// still see them withdrawn after Keepalived quiesces, before changing links.
	if !mutating && domain.UsesNetworkServices(old) && old.NetworkServices.HA != nil && old.NetworkServices.HA.Enabled {
		devices := map[string]string{}
		for _, iface := range old.Interfaces {
			devices[iface.ID] = iface.SystemName
		}
		for _, group := range old.NetworkServices.HA.Groups {
			if index := indices[devices[group.InterfaceID]]; index != 0 {
				for _, raw := range group.Addresses {
					prefix, err := netip.ParsePrefix(raw)
					if err != nil {
						return conflict("invalid previous VIP")
					}
					knownAddresses[resources.Address{IfIndex: index, Prefix: prefix.String()}] = true
				}
			}
		}
	}
	for _, i := range target.Interfaces {
		l, exists := byName[i.SystemName]
		if !exists {
			continue
		}
		if i.MACAddress != "" && !strings.EqualFold(i.MACAddress, l.MAC) {
			return conflict("managed link MAC identity changed")
		}
		if l.MasterIndex != 0 || l.Master != "" {
			return conflict("managed link has a foreign master/VRF")
		}
		if i.Mode == domain.InterfaceVLANSub {
			if _, owned := previous[i.SystemName]; !mutating && !owned {
				return conflict("target VLAN already exists without an applied owner")
			}
			parent := ""
			for _, j := range target.Interfaces {
				if j.ID == i.ParentInterfaceID {
					parent = j.SystemName
				}
			}
			if l.Kind != "vlan" || l.VLANID != i.VLANID || (l.ParentIndex != indices[parent] && l.Parent != parent) {
				// Recreating a VLAN changes ifindex and therefore invalidates route
				// claims. Require a separate removal commit for the first profile.
				return conflict("existing VLAN differs from target identity")
			}
		}
		for _, raw := range append(slices.Clone(i.IPv4Addresses), i.IPv6Addresses...) {
			a, e := netip.ParsePrefix(raw)
			if e != nil {
				return conflict("invalid target address")
			}
			for _, actual := range s.Addresses {
				b, e := netip.ParsePrefix(actual.Prefix)
				if e != nil {
					return conflict("invalid observed address")
				}
				proven := knownAddresses[actual]
				if !mutating {
					proven = previousAddresses[actual]
				}
				if b.Addr() == a.Addr() && (!proven || actual.IfIndex != l.Index) {
					return conflict("target address already belongs to an unproven owner")
				}
			}
		}
	}
	for name, i := range previous {
		l, present := byName[name]
		if !present {
			continue
		}
		j, remains := next[name]
		removed := !remains || i.Mode != j.Mode || i.VLANID != j.VLANID || i.ParentInterfaceID != j.ParentInterfaceID
		down := remains && !j.AdminState && slices.Contains(l.Flags, "UP")
		mtu := remains && j.MTU > 0 && l.MTU != j.MTU
		addressesRemoved := remains && (!containsAddresses(j.IPv4Addresses, i.IPv4Addresses) || !containsAddresses(j.IPv6Addresses, i.IPv6Addresses))
		if !removed && !down && !mtu && !addressesRemoved {
			continue
		}
		if i.MACAddress != "" && !strings.EqualFold(i.MACAddress, l.MAC) {
			return conflict("affected link MAC identity changed")
		}
		if i.Mode == domain.InterfaceVLANSub {
			parent := ""
			for _, j := range old.Interfaces {
				if j.ID == i.ParentInterfaceID {
					parent = j.SystemName
				}
			}
			if l.Kind != "vlan" || l.VLANID != i.VLANID || (l.ParentIndex != indices[parent] && l.Parent != parent) {
				return conflict("previous VLAN identity changed")
			}
		}
		if i.Mode == domain.InterfaceManagement {
			return conflict("M5 cannot change a management link")
		}
		if l.MasterIndex != 0 || l.Master != "" {
			return conflict("affected link has a foreign master/VRF")
		}
		for _, rule := range s.Rules {
			if rule.InputInterface == name || rule.OutputInterface == name {
				return conflict("affected link has an external routing policy rule")
			}
		}
		for _, child := range s.Links {
			if child.ParentIndex != l.Index && child.Parent != name && child.MasterIndex != l.Index && child.Master != name {
				continue
			}
			ci, managed := previous[child.Name]
			if !managed || ci.Mode != domain.InterfaceVLANSub {
				return conflict("affected link has a foreign dependent link")
			}
		}
		for _, a := range s.Addresses {
			if a.IfIndex != l.Index {
				continue
			}
			v, e := netip.ParsePrefix(a.Prefix)
			if e != nil {
				return conflict("invalid affected address")
			}
			if !knownAddresses[a] && !(v.Addr().Is6() && v.Addr().IsLinkLocalUnicast()) {
				return conflict("affected link has an unowned address/VIP")
			}
		}
		for _, r := range s.Routes {
			if r.Unsupported && r.Key.IfIndex == 0 && len(r.NextHops) == 0 {
				return conflict("unresolved route attributes prevent link ownership proof")
			}
			references := r.Key.IfIndex == l.Index
			for _, h := range r.NextHops {
				references = references || indices[h.Device] == l.Index
			}
			if !references {
				continue
			}
			if ownedRoute(r, p) || connectedConsequence(r, s, knownAddresses) {
				continue
			}
			if !mutating && routingEnabled(old) && (r.Protocol == 186 || r.Protocol == 188) && r.Key.Table == 254 {
				continue
			}
			return conflict("affected link still has an external route reference")
		}
	}
	return nil
}

func containsAddresses(target, old []string) bool {
	for _, a := range old {
		if !slices.Contains(target, a) {
			return false
		}
	}
	return true
}
func ownedRoute(r resources.Route, p ns.OwnershipPlan) bool {
	if len(r.NextHops) != 0 || r.Unsupported {
		return false
	}
	for _, c := range append(slices.Clone(p.Previous), p.Target...) {
		if c.Key == r.Key && c.Protocol == r.Protocol {
			return true
		}
	}
	return false
}
func connectedConsequence(r resources.Route, s resources.KernelSnapshot, known map[resources.Address]bool) bool {
	if r.Protocol != 2 || r.Key.Gateway != "" || len(r.NextHops) != 0 || r.Unsupported {
		return false
	}
	// Linux creates this IPv6 multicast route when an IPv6 link is brought up.
	if r.Key.Family == 6 && r.Key.Table == 255 && r.Key.Type == 5 && r.Key.Prefix == "ff00::/8" {
		return true
	}
	// Linux's automatic IPv6 multicast route is not an M1 static claim. Keep
	// recognizing it when an ordinary link change removes kernel consequences.
	if r.Key.Family == 6 && r.Key.Type == 5 && r.Key.Table == 255 && r.Key.Prefix == "ff00::/8" {
		return true
	}
	for _, a := range s.Addresses {
		if a.IfIndex != r.Key.IfIndex {
			continue
		}
		v, e := netip.ParsePrefix(a.Prefix)
		if e != nil {
			continue
		}
		if !known[a] && !(v.Addr().Is6() && v.Addr().IsLinkLocalUnicast()) {
			continue
		}
		if r.Key.Type == 1 && r.Key.Table == 254 && r.Key.Prefix == v.Masked().String() {
			return true
		}
		if r.Key.Table != 255 {
			continue
		}
		if r.Key.Type == 2 && r.Key.Prefix == netip.PrefixFrom(v.Addr(), v.Addr().BitLen()).String() {
			return true
		}
		if r.Key.Type == 3 && v.Addr().Is4() {
			first := v.Masked().Addr().As4()
			last := first
			for bit := v.Bits(); bit < 32; bit++ {
				last[bit/8] |= 1 << (7 - bit%8)
			}
			if r.Key.Prefix == netip.PrefixFrom(netip.AddrFrom4(first), 32).String() || r.Key.Prefix == netip.PrefixFrom(netip.AddrFrom4(last), 32).String() {
				return true
			}
		}
	}
	return false
}
