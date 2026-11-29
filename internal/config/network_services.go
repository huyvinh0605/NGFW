package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
)

// ValidationIssue is stable, bounded and safe for management responses. Pure
// validators inspect intent only: no installed tools, secrets, routes or sockets.
type ValidationIssue struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (v ValidationIssue) String() string { return v.Code + " " + v.Path + ": " + v.Message }

type networkValidator struct {
	c          domain.Config
	issues     []ValidationIssue
	interfaces map[string]domain.Interface
	zones      map[string]bool
	management map[string]bool
	local      map[netip.Addr]bool
}

var networkID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
var secretID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}@[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)
var dnsName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

func newNetworkValidator(c domain.Config) *networkValidator {
	v := &networkValidator{c: c, interfaces: map[string]domain.Interface{}, zones: map[string]bool{}, management: map[string]bool{}, local: map[netip.Addr]bool{}}
	for _, z := range c.Zones {
		v.zones[z.ID] = true
	}
	for _, i := range c.Interfaces {
		v.interfaces[i.ID] = i
		if i.Mode == domain.InterfaceManagement || strings.EqualFold(i.ZoneID, "mgmt") {
			v.management[i.ZoneID] = true
		}
		for _, s := range i.IPv4Addresses {
			if p, e := netip.ParsePrefix(s); e == nil {
				v.local[p.Addr()] = true
			}
		}
	}
	return v
}

func (v *networkValidator) add(path, code, message string) {
	v.issues = append(v.issues, ValidationIssue{path, code, message})
}
func (v *networkValidator) invalid(path, message string) { v.add(path, "M5_FIELD_INVALID", message) }
func (v *networkValidator) ref(path, message string)     { v.add(path, "M5_REFERENCE_MISSING", message) }
func (v *networkValidator) conflict(path, message string) {
	v.add(path, "M5_RESOURCE_CONFLICT", message)
}
func (v *networkValidator) id(path, id string, seen map[string]bool) {
	if !networkID.MatchString(id) || strings.HasPrefix(strings.ToLower(id), "ngfw_") {
		v.invalid(path, "expected a unique 1..48 character identifier outside the reserved ngfw_ namespace")
	}
	if seen[id] {
		v.invalid(path, "duplicate identifier")
	}
	seen[id] = true
}
func (v *networkValidator) count(path string, n, min, max int) {
	if n < min || n > max {
		v.invalid(path, fmt.Sprintf("expected %d..%d entries", min, max))
	}
}
func (v *networkValidator) enum(path, value string, values ...string) {
	for _, s := range values {
		if value == s {
			return
		}
	}
	v.invalid(path, "unsupported value")
}
func (v *networkValidator) number(path string, n, def, min, max uint64) {
	if n == 0 {
		n = def
	}
	if n < min || n > max {
		v.invalid(path, fmt.Sprintf("expected %d..%d", min, max))
	}
}
func (v *networkValidator) secret(path, s string) {
	if s != "" && !secretID.MatchString(s) {
		v.invalid(path, "expected an opaque name@version secret reference")
	}
}
func ipv4(s string) (netip.Addr, bool) {
	a, e := netip.ParseAddr(s)
	return a, e == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsLoopback() && a.String() == s
}
func prefix4(s string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(s)
	return p, e == nil && p.Addr().Is4() && p == p.Masked() && p.String() == s
}
func (v *networkValidator) address(path, s string) netip.Addr {
	a, ok := ipv4(s)
	if !ok {
		v.invalid(path, "expected a canonical unicast IPv4 address")
	}
	return a
}
func (v *networkValidator) prefix(path, s string) netip.Prefix {
	p, ok := prefix4(s)
	if !ok {
		v.invalid(path, "expected a canonical IPv4 network prefix")
	}
	return p
}
func (v *networkValidator) iface(path, id, zone string) (domain.Interface, bool) {
	i, ok := v.interfaces[id]
	if !ok {
		v.ref(path, "unknown interface")
		return i, false
	}
	if !i.AdminState || (i.Mode != domain.InterfaceL3 && i.Mode != domain.InterfaceVLANSub) || len(i.IPv4Addresses) == 0 || v.management[i.ZoneID] {
		v.invalid(path, "requires an UP IPv4 L3 or VLAN interface outside MGMT")
		return i, false
	}
	if zone != "" && i.ZoneID != zone {
		v.invalid(path, "dynamic next-hop interface must belong to the declared routing zone")
		return i, false
	}
	return i, true
}
func owns(i domain.Interface, a netip.Addr) bool {
	for _, s := range i.IPv4Addresses {
		if p, e := netip.ParsePrefix(s); e == nil && p.Addr() == a {
			return true
		}
	}
	return false
}
func onLink(i domain.Interface, a netip.Addr) bool {
	for _, s := range i.IPv4Addresses {
		if p, e := netip.ParsePrefix(s); e == nil && p.Contains(a) && p.Addr() != a && a != p.Masked().Addr() {
			if p.Bits() < 31 {
				b := p.Masked().Addr().As4()
				last := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
				last |= ^uint32(0) >> uint(p.Bits())
				x := a.As4()
				if uint32(x[0])<<24|uint32(x[1])<<16|uint32(x[2])<<8|uint32(x[3]) == last {
					continue
				}
			}
			return true
		}
	}
	return false
}
func (v *networkValidator) protected(path string, p netip.Prefix, zone string) {
	if !p.IsValid() || p.Bits() == 0 {
		return
	} // /0 is explicitly guarded by the renderer.
	for _, i := range v.c.Interfaces {
		for _, s := range i.IPv4Addresses {
			q, e := netip.ParsePrefix(s)
			if e != nil || !q.Addr().Is4() {
				continue
			}
			if p.Contains(q.Addr()) || (p.Overlaps(q.Masked()) && (v.management[i.ZoneID] || i.ZoneID != zone)) {
				v.conflict(path, "prefix overlaps local or another zone's configured network")
				return
			}
		}
	}
}
func safePath(s string) bool {
	if len(s) == 0 || len(s) > 256 || s[0] != '/' || strings.ContainsAny(s, "?#\\") {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}
func validDNS(s string) bool {
	_, address := netip.ParseAddr(s)
	return len(s) > 0 && len(s) <= 253 && dnsName.MatchString(s) && address != nil
}

func ValidateNetworkServices(c domain.Config) []ValidationIssue {
	if c.NetworkServices == nil {
		return nil
	}
	v := newNetworkValidator(c)
	if c.NetworkServices.Schema != domain.NetworkServicesSchema {
		v.add("network_services.schema", "M5_SCHEMA_UNSUPPORTED", "only schema 1 is supported")
	}
	for _, fn := range []func(domain.Config) []ValidationIssue{ValidateRouting, ValidateRoutePolicy, ValidateWAN, ValidateLoadBalancer, ValidateHA, ValidateResourceConflicts} {
		v.issues = append(v.issues, fn(c)...)
	}
	return v.issues
}

func ValidateResourceConflicts(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	n := c.NetworkServices
	if n == nil || !n.Enabled {
		return nil
	}
	if n.LoadBalancer != nil && n.LoadBalancer.Enabled && domain.UsesM4(c) {
		v.add("network_services.load_balancer", "M5_M4_LB_CONFLICT", "M4 request inspection and HAProxy delivery cannot be active together")
	}
	if r := n.Routing; r != nil && r.Enabled {
		multipath := (r.OSPF != nil && r.OSPF.Enabled && r.OSPF.MaxPaths > 1) || (r.BGP != nil && r.BGP.Enabled && r.BGP.MaxPaths > 1)
		if multipath {
			for _, nat := range c.NATRules {
				if !nat.Enabled || (nat.SourceZone != r.ZoneID && nat.DestinationZone != r.ZoneID) {
					continue
				}
				for _, text := range []string{nat.SourceNetwork, nat.DestinationNetwork} {
					for _, remote := range r.ReachablePrefixes {
						p, valid := prefix4(remote)
						q, selectorValid := prefix4(text)
						if text == "" || (valid && selectorValid && p.Overlaps(q)) {
							v.add("network_services.routing", "M5_UNSUPPORTED_COMBINATION", "routed ECMP cannot overlap enabled NAT in the routing zone")
							return v.issues
						}
					}
				}
			}
		}
	}
	if n.Routing != nil && n.Routing.Enabled && n.Routing.OSPF != nil && n.Routing.OSPF.Enabled && n.Routing.BGP != nil && n.Routing.BGP.Enabled {
		ob, bo := false, false
		for _, r := range n.Routing.OSPF.Redistribute {
			ob = ob || r.Source == "BGP"
		}
		for _, r := range n.Routing.BGP.Redistribute {
			bo = bo || r.Source == "OSPF"
		}
		if ob && bo {
			v.add("network_services.routing", "M5_UNSUPPORTED_COMBINATION", "bidirectional OSPF/BGP redistribution is not supported")
		}
	}
	return v.issues
}
