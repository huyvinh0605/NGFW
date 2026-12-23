// Package nftguard owns only the M5 local-service table. It never edits the M1
// forwarding tables, conntrack entries, or another component's base chains.
package nftguard

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const Table = "ngfw_m5_services"
const owner = "owner=ngfw-engine schema=1"
const maxRules = 4096

type object = map[string]any
type document struct {
	NFT []object `json:"nftables"`
}
type listener struct {
	Address string
	Port    uint16
}
type compiler struct {
	doc   document
	rules int
}

var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

func match(left, right any) object {
	if l, ok := left.(map[string]any); ok {
		if v, ok := l["ct"].(map[string]any); ok {
			if v["key"] == "direction" {
				if right == "original" {
					right = 0
				}
				if right == "reply" {
					right = 1
				}
			}
			if v["key"] == "state" && right == "established" {
				right = 2
			}
		}
	}
	return object{"match": object{"op": "==", "left": left, "right": right}}
}
func meta(key string) object { return object{"meta": object{"key": key}} }
func payload(proto, field string) object {
	return object{"payload": object{"protocol": proto, "field": field}}
}
func ct(key string) object { return object{"ct": object{"key": key}} }
func original(key, _ string) object {
	v := object{"key": key, "dir": "original"}
	// Every address use follows an explicit IPv4 payload predicate. libnftables
	// infers that family and does not retain a redundant family key on readback.
	return object{"ct": v}
}
func ip(value string) any {
	if p, e := netip.ParsePrefix(value); e == nil {
		if p.Bits() == 32 {
			return p.Addr().String()
		}
		return object{"prefix": object{"addr": p.Masked().Addr().String(), "len": p.Bits()}}
	}
	return value
}
func (b *compiler) chain(name, hook string) {
	v := object{"family": "inet", "table": Table, "name": name}
	if hook != "" {
		v["type"] = "filter"
		v["hook"] = hook
		v["prio"] = -5
		v["policy"] = "accept"
	}
	b.doc.NFT = append(b.doc.NFT, object{"chain": v})
}
func (b *compiler) rule(chain, label, verdict string, conditions ...object) {
	expr := make([]object, 0, len(conditions)+2)
	expr = append(expr, conditions...)
	expr = append(expr, object{"counter": nil})
	if strings.HasPrefix(verdict, "jump:") {
		expr = append(expr, object{"jump": object{"target": strings.TrimPrefix(verdict, "jump:")}})
	} else {
		expr = append(expr, object{verdict: nil})
	}
	b.doc.NFT = append(b.doc.NFT, object{"rule": object{"family": "inet", "table": Table, "chain": chain, "expr": expr, "comment": "m5:" + label}})
	b.rules++
}
func inputEndpoint(name, source, dest string) []object {
	return []object{match(meta("iifname"), name), match(payload("ip", "saddr"), ip(source)), match(payload("ip", "daddr"), dest)}
}
func appendConditions(a []object, more ...object) []object { return append(a, more...) }
func interfaces(c domain.Config) map[string]domain.Interface {
	out := map[string]domain.Interface{}
	for _, i := range c.Interfaces {
		out[i.ID] = i
	}
	return out
}
func sortedUnique(values []string) []string {
	sort.Strings(values)
	out := values[:0]
	for _, v := range values {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

// CompileNetworkServiceGuard is pure. Open selects only target intent. Closed
// scopes the union of both generations and closes ALL M5 input, conservatively
// including existing control traffic, until the coordinator verifies the target.
// During staging the dedicated proxy UID can reach only old/target backend/check
// tuples and genuine established replies to the owned listener connections.
func CompileNetworkServiceGuard(previous, target domain.Config, generation ns.Generation, open bool, serviceUID uint32) ([]byte, error) {
	if generation == 0 {
		return nil, guardError("COMPILE", ns.ErrValidation, nil)
	}
	configs := []domain.Config{target}
	if !open {
		configs = []domain.Config{previous, target}
	}
	bgp, ospf, bfd, vrrp, proxy := false, false, false, false, false
	listeners := map[listener]bool{}
	for _, c := range configs {
		if !domain.UsesNetworkServices(c) {
			continue
		}
		if issues := (config.Validator{}).Validate(c); len(issues) > 0 {
			return nil, guardError("COMPILE", ns.ErrValidation, nil)
		}
		for _, i := range c.Interfaces {
			if !interfaceName.MatchString(i.SystemName) {
				return nil, guardError("COMPILE", ns.ErrValidation, nil)
			}
		}
		n := c.NetworkServices
		if r := n.Routing; r != nil && r.Enabled {
			bgp = bgp || (r.BGP != nil && r.BGP.Enabled)
			ospf = ospf || (r.OSPF != nil && r.OSPF.Enabled)
			bfd = bfd || r.BFD.Enabled
		}
		vrrp = vrrp || (n.HA != nil && n.HA.Enabled)
		if l := n.LoadBalancer; l != nil && l.Enabled {
			proxy = true
			for _, s := range l.Services {
				listeners[listener{s.ListenAddress, s.Port}] = true
			}
		}
	}
	if proxy && (serviceUID == 0 || serviceUID == ^uint32(0)) {
		return nil, guardError("COMPILE", ns.ErrValidation, nil)
	}
	if bgp {
		for s := range listeners {
			if s.Port == 179 {
				return nil, guardError("COMPILE", ns.ErrConflict, nil)
			}
		}
	}
	b := &compiler{doc: document{NFT: []object{}}}
	if !bgp && !ospf && !bfd && !vrrp && !proxy {
		return json.Marshal(b.doc)
	}
	digest, _ := json.Marshal(struct {
		Previous, Target domain.Config
		Open             bool
		UID              uint32
	}{previous, target, open, serviceUID})
	b.doc.NFT = append(b.doc.NFT, object{"table": object{"family": "inet", "name": Table, "comment": fmt.Sprintf("%s generation=%d intent=%s", owner, generation, state.Digest(digest))}})
	b.chain("input", "input")
	b.chain("output", "output")
	for _, pair := range []struct {
		yes  bool
		name string
	}{{bgp, "bgp"}, {bgp, "bgp_reply"}, {ospf, "ospf"}, {bfd, "bfd"}, {vrrp, "vrrp"}, {proxy, "services"}, {proxy, "proxy_out"}} {
		if pair.yes {
			b.chain(pair.name, "")
		}
	}
	if bgp {
		b.rule("input", "bgp:scope", "jump:bgp", match(payload("tcp", "dport"), 179))
		b.rule("input", "bgp_reply:scope", "jump:bgp_reply", match(payload("tcp", "sport"), 179))
	}
	if ospf {
		b.rule("input", "ospf:scope", "jump:ospf", match(payload("ip", "protocol"), 89))
	}
	if bfd {
		b.rule("input", "bfd:scope", "jump:bfd", match(payload("udp", "dport"), 3784))
	}
	if vrrp {
		b.rule("input", "vrrp:scope", "jump:vrrp", match(payload("ip", "protocol"), 112))
	}
	tuples := make([]listener, 0, len(listeners))
	for s := range listeners {
		tuples = append(tuples, s)
	}
	sort.Slice(tuples, func(i, j int) bool {
		if tuples[i].Address != tuples[j].Address {
			return tuples[i].Address < tuples[j].Address
		}
		return tuples[i].Port < tuples[j].Port
	})
	for _, s := range tuples {
		b.rule("input", "listener:scope", "jump:services", match(payload("ip", "daddr"), s.Address), match(payload("tcp", "dport"), s.Port))
	}
	if proxy {
		b.rule("output", "proxy:uid", "jump:proxy_out", match(meta("skuid"), serviceUID))
	}
	// The compiler only emits return verdicts inside an authorized scope. An
	// external base chain retains authority to drop the packet later.
	if open && domain.UsesNetworkServices(target) {
		b.allowRouting(target)
		b.allowVRRP(target)
		b.allowListeners(target)
	}
	if proxy {
		b.allowProxyOutput(configs)
	}
	for _, pair := range []struct {
		yes  bool
		name string
	}{{bgp, "bgp"}, {bgp, "bgp_reply"}, {ospf, "ospf"}, {bfd, "bfd"}, {vrrp, "vrrp"}, {proxy, "services"}, {proxy, "proxy_out"}} {
		if pair.yes {
			b.rule(pair.name, pair.name+":drop", "drop")
		}
	}
	if b.rules > maxRules {
		return nil, guardError("COMPILE", "M5_OUTPUT_LIMIT", nil)
	}
	raw, e := json.Marshal(b.doc)
	if len(raw) > state.MaxArtifactBytes {
		return nil, guardError("COMPILE", "M5_OUTPUT_LIMIT", nil)
	}
	return raw, e
}

func (b *compiler) allowRouting(c domain.Config) {
	r := c.NetworkServices.Routing
	if r == nil || !r.Enabled {
		return
	}
	ifs := interfaces(c)
	if r.BGP != nil && r.BGP.Enabled {
		for _, n := range r.BGP.Neighbors {
			if n.Shutdown {
				continue
			}
			conditions := inputEndpoint(ifs[n.InterfaceID].SystemName, n.Address, n.UpdateSource)
			b.rule("bgp", "bgp:"+n.ID+":allow", "return", conditions...)
			b.rule("bgp_reply", "bgp:"+n.ID+":reply", "return", appendConditions(inputEndpoint(ifs[n.InterfaceID].SystemName, n.Address, n.UpdateSource), match(ct("state"), "established"), match(ct("direction"), "reply"), match(original("saddr", "ip"), n.UpdateSource), match(original("daddr", "ip"), n.Address), match(original("proto-dst", ""), 179))...)
		}
	}
	if r.OSPF != nil && r.OSPF.Enabled {
		for _, o := range r.OSPF.Interfaces {
			if o.Passive == nil || *o.Passive {
				continue
			}
			i := ifs[o.InterfaceID]
			sources, dests := []string{}, []string{"224.0.0.5", "224.0.0.6"}
			for _, s := range i.IPv4Addresses {
				p, _ := netip.ParsePrefix(s)
				sources = append(sources, p.Masked().String())
				dests = append(dests, p.Addr().String())
			}
			for _, source := range sortedUnique(sources) {
				for _, dest := range sortedUnique(dests) {
					b.rule("ospf", "ospf:"+i.ID+":allow", "return", appendConditions(inputEndpoint(i.SystemName, source, dest), match(payload("ip", "ttl"), 1))...)
				}
			}
		}
	}
	if r.BFD.Enabled {
		peers := map[string]domain.BFDPeer{}
		for _, p := range r.BFD.Peers {
			peers[p.InterfaceID+"/"+p.Address+"/"+p.LocalAddress] = p
		}
		if r.BGP != nil && r.BGP.Enabled {
			for _, n := range r.BGP.Neighbors {
				if !n.Shutdown && n.BFDProfileID != "" {
					p := domain.BFDPeer{ID: n.ID, InterfaceID: n.InterfaceID, Address: n.Address, LocalAddress: n.UpdateSource}
					peers[p.InterfaceID+"/"+p.Address+"/"+p.LocalAddress] = p
				}
			}
		}
		keys := make([]string, 0, len(peers))
		for k := range peers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := peers[k]
			b.rule("bfd", "bfd:"+p.ID+":allow", "return", appendConditions(inputEndpoint(ifs[p.InterfaceID].SystemName, p.Address, p.LocalAddress), match(payload("ip", "ttl"), 255))...)
		}
	}
}
func (b *compiler) allowVRRP(c domain.Config) {
	h := c.NetworkServices.HA
	if h == nil || !h.Enabled {
		return
	}
	ifs := interfaces(c)
	for _, g := range h.Groups {
		for _, peer := range g.Peers {
			b.rule("vrrp", "vrrp:"+g.ID+":allow", "return", appendConditions(inputEndpoint(ifs[g.InterfaceID].SystemName, peer, g.LocalAddress), match(payload("ip", "ttl"), 255))...)
		}
	}
}
func (b *compiler) allowListeners(c domain.Config) {
	l := c.NetworkServices.LoadBalancer
	if l == nil || !l.Enabled {
		return
	}
	for _, s := range l.Services {
		for _, i := range c.Interfaces {
			if !i.AdminState {
				continue
			}
			found := false
			for _, z := range s.Access.SourceZones {
				found = found || z == i.ZoneID
			}
			if !found {
				continue
			}
			for _, source := range s.Access.SourceCIDRs {
				b.rule("services", "listener:"+s.ID+":allow", "return", appendConditions(inputEndpoint(i.SystemName, source, s.ListenAddress), match(payload("tcp", "dport"), s.Port))...)
			}
		}
	}
}
func (b *compiler) allowProxyOutput(configs []domain.Config) {
	backends := map[listener]bool{}
	listeners := map[listener]bool{}
	for _, c := range configs {
		if !domain.UsesNetworkServices(c) || c.NetworkServices.LoadBalancer == nil || !c.NetworkServices.LoadBalancer.Enabled {
			continue
		}
		l := c.NetworkServices.LoadBalancer
		used := map[string]bool{}
		for _, s := range l.Services {
			listeners[listener{s.ListenAddress, s.Port}] = true
			used[s.BackendID] = true
			for _, route := range s.Rules {
				used[route.BackendID] = true
			}
		}
		for _, p := range l.Backends {
			if !used[p.ID] {
				continue
			}
			for _, s := range p.Servers {
				backends[listener{s.Address, s.Port}] = true
				if p.Health.Port != 0 {
					backends[listener{s.Address, p.Health.Port}] = true
				}
			}
		}
	}
	list := func(m map[listener]bool) []listener {
		out := []listener{}
		for s := range m {
			out = append(out, s)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Address != out[j].Address {
				return out[i].Address < out[j].Address
			}
			return out[i].Port < out[j].Port
		})
		return out
	}
	for _, s := range list(backends) {
		b.rule("proxy_out", "proxy:backend", "return", match(payload("ip", "daddr"), s.Address), match(payload("tcp", "dport"), s.Port), match(ct("direction"), "original"))
	}
	for _, s := range list(listeners) {
		b.rule("proxy_out", "proxy:client_reply", "return", match(payload("ip", "saddr"), s.Address), match(payload("tcp", "sport"), s.Port), match(ct("state"), "established"), match(ct("direction"), "reply"), match(original("daddr", "ip"), s.Address), match(original("proto-dst", ""), s.Port))
	}
}
