package observer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"

	"github.com/kltngfw/ngfw/internal/netserviceexec"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

type IPObserver struct {
	Runner      netserviceexec.Runner
	PolicyRules bool
}

func (o IPObserver) read(ctx context.Context, args []string, target any) error {
	r, e := o.Runner.Run(ctx, netserviceexec.Command{Tool: netserviceexec.IP, Phase: netserviceexec.Snapshot, Args: args})
	if e != nil {
		return e
	}
	if r.ExitCode != 0 || r.Truncated || r.HadStderr || len(r.Stderr) > 0 || len(r.Stdout) > 2<<20 {
		return errors.New("M5_VERIFY_FAILED: incomplete kernel observation")
	}
	if e = json.Unmarshal(r.Stdout, target); e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: kernel JSON")
	}
	return nil
}

func (o IPObserver) Observe(ctx context.Context) (resources.KernelSnapshot, error) {
	var s resources.KernelSnapshot
	if o.Runner == nil {
		return s, errors.New("M5_TOOL_UNAVAILABLE: ip observer")
	}
	var links []struct {
		resources.Link
		Master json.RawMessage `json:"master"`
		Info   struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID int `json:"id"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if e := o.read(ctx, []string{"-details", "-json", "link", "show"}, &links); e != nil {
		return s, e
	}
	if links == nil || len(links) > 4096 {
		return resources.KernelSnapshot{}, errors.New("M5_CAPABILITY_UNSUPPORTED: ip link JSON")
	}
	for _, raw := range links {
		l := raw.Link
		l.Kind, l.VLANID = raw.Info.Kind, raw.Info.Data.ID
		if len(raw.Master) != 0 {
			if json.Unmarshal(raw.Master, &l.MasterIndex) != nil || l.MasterIndex <= 0 {
				if json.Unmarshal(raw.Master, &l.Master) != nil || l.Master == "" {
					return s, errors.New("M5_CAPABILITY_UNSUPPORTED: link master")
				}
				l.MasterIndex = 0
			}
		}
		s.Links = append(s.Links, l)
	}
	byName := map[string]int{}
	indices := map[int]bool{}
	for _, l := range s.Links {
		if l.Index <= 0 || l.Name == "" || indices[l.Index] || byName[l.Name] != 0 {
			return resources.KernelSnapshot{}, errors.New("M5_VERIFY_FAILED: inconsistent kernel links")
		}
		byName[l.Name] = l.Index
		indices[l.Index] = true
	}
	var addresses []struct {
		Index int    `json:"ifindex"`
		Name  string `json:"ifname"`
		Info  []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Bits   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if e := o.read(ctx, []string{"-json", "address", "show"}, &addresses); e != nil {
		return resources.KernelSnapshot{}, e
	}
	if addresses == nil || len(addresses) > 4096 {
		return s, errors.New("M5_OUTPUT_LIMIT: kernel addresses")
	}
	seenAddresses := map[resources.Address]bool{}
	for _, row := range addresses {
		if byName[row.Name] != row.Index || row.Index <= 0 {
			return s, errors.New("M5_VERIFY_FAILED: address link identity")
		}
		for _, a := range row.Info {
			ip, e := netip.ParseAddr(a.Local)
			if e != nil || ip.Zone() != "" || (a.Family != "inet" && a.Family != "inet6") || (a.Family == "inet") != ip.Is4() || a.Bits < 0 || a.Bits > ip.BitLen() {
				return s, errors.New("M5_VERIFY_FAILED: kernel address")
			}
			entry := resources.Address{IfIndex: row.Index, Prefix: netip.PrefixFrom(ip, a.Bits).String()}
			if seenAddresses[entry] || len(s.Addresses) >= 8192 {
				return s, errors.New("M5_VERIFY_FAILED: duplicate/excess kernel addresses")
			}
			seenAddresses[entry] = true
			s.Addresses = append(s.Addresses, entry)
		}
	}
	for _, family := range []uint8{4, 6} {
		if e := o.routes(ctx, family, byName, &s); e != nil {
			return resources.KernelSnapshot{}, e
		}
		if o.PolicyRules {
			if e := o.rules(ctx, family, &s); e != nil {
				return resources.KernelSnapshot{}, e
			}
		}
	}
	return s, nil
}

func (o IPObserver) rules(ctx context.Context, family uint8, s *resources.KernelSnapshot) error {
	var raw []json.RawMessage
	if err := o.read(ctx, []string{"-" + strconv.Itoa(int(family)), "-json", "rule", "show"}, &raw); err != nil {
		return err
	}
	if raw == nil || len(raw) > 512 {
		return errors.New("M5_OUTPUT_LIMIT: kernel rules")
	}
	for _, body := range raw {
		var row struct {
			Priority *uint32 `json:"priority"`
			Input    string  `json:"iif"`
			Output   string  `json:"oif"`
		}
		if len(body) > 4096 || json.Unmarshal(body, &row) != nil || row.Priority == nil ||
			len(row.Input) > 64 || len(row.Output) > 64 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: kernel rule JSON")
		}
		s.Rules = append(s.Rules, resources.RoutingRule{Family: family, Priority: *row.Priority,
			InputInterface: row.Input, OutputInterface: row.Output, Native: body})
	}
	return nil
}

func (o IPObserver) routes(ctx context.Context, family uint8, byName map[string]int, s *resources.KernelSnapshot) error {
	var raw []struct {
		Destination string              `json:"dst"`
		Gateway     string              `json:"gateway"`
		Device      string              `json:"dev"`
		Metric      uint32              `json:"metric"`
		Type        json.RawMessage     `json:"type"`
		Table       json.RawMessage     `json:"table"`
		Protocol    json.RawMessage     `json:"protocol"`
		NextHops    []resources.NextHop `json:"nexthops"`
		NHID        json.RawMessage     `json:"nhid"`
		NHInfo      json.RawMessage     `json:"nh_info"`
		Encap       json.RawMessage     `json:"encap"`
		Via         json.RawMessage     `json:"via"`
		Source      json.RawMessage     `json:"src"`
		TOS         json.RawMessage     `json:"tos"`
		Metrics     json.RawMessage     `json:"metrics"`
		Flags       []string            `json:"flags"`
	}
	// iproute2 suppresses RTPROT_BOOT in ordinary output. Details makes the
	// actual protocol explicit; absence must never be guessed as protocol 0/3.
	if e := o.read(ctx, []string{"-" + strconv.Itoa(int(family)), "-details", "-N", "-json", "route", "show", "table", "all"}, &raw); e != nil {
		return e
	}
	if raw == nil || len(raw) > 4096 {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: ip route JSON")
	}
	for _, r := range raw {
		if len(r.Protocol) == 0 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: missing detailed route protocol")
		}
		prefix := r.Destination
		if prefix == "default" {
			prefix = "0.0.0.0/0"
			if family == 6 {
				prefix = "::/0"
			}
		}
		p, e := netip.ParsePrefix(prefix)
		if e != nil {
			if a, err := netip.ParseAddr(prefix); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				return errors.New("M5_VERIFY_FAILED: invalid kernel route prefix")
			}
		}
		if (family == 4) != p.Addr().Is4() {
			return errors.New("M5_VERIFY_FAILED: mixed route family")
		}
		table, e := kernelNumber(r.Table, map[string]uint32{"main": 254, "local": 255, "default": 253}, 254)
		if e != nil {
			return e
		}
		protocol, e := kernelNumber(r.Protocol, map[string]uint32{"unspec": 0, "redirect": 1, "kernel": 2, "boot": 3, "static": 4, "gated": 8, "ra": 9, "zebra": 11, "bird": 12, "dnrouted": 13, "xorp": 14, "ntk": 15, "dhcp": 16, "babel": 42, "bgp": 186, "isis": 187, "ospf": 188, "rip": 189, "ripng": 190, "nhrp": 191, "eigrp": 192, "ldp": 193, "sharp": 194, "pbr": 195, "zstatic": 196, "openfabric": 197, "srte": 198, "ngfw_m1": 200}, 0)
		if e != nil || protocol > 255 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: route protocol")
		}
		typ, e := kernelNumber(r.Type, map[string]uint32{"unicast": 1, "local": 2, "broadcast": 3, "anycast": 4, "multicast": 5, "blackhole": 6, "unreachable": 7, "prohibit": 8, "throw": 9}, 1)
		switch typ {
		case 1, 2, 3, 4, 5, 6, 7, 8, 9:
		default:
			return errors.New("M5_CAPABILITY_UNSUPPORTED: route type")
		}
		if e != nil || len(r.NextHops) > 8 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: route type/nexthops")
		}
		if r.Gateway != "" {
			if a, e := netip.ParseAddr(r.Gateway); e != nil || (family == 4) != a.Is4() || a.Zone() != "" {
				return errors.New("M5_VERIFY_FAILED: gateway")
			}
		}
		if r.Device != "" && byName[r.Device] == 0 {
			return errors.New("M5_VERIFY_FAILED: route references unknown link")
		}
		for _, h := range r.NextHops {
			if byName[h.Device] == 0 || h.Weight < 1 || h.Weight > 256 {
				return errors.New("M5_VERIFY_FAILED: invalid nexthop link/weight")
			}
			if h.Gateway != "" {
				if a, e := netip.ParseAddr(h.Gateway); e != nil || (family == 4) != a.Is4() || a.Zone() != "" {
					return errors.New("M5_VERIFY_FAILED: invalid nexthop gateway")
				}
			}
		}
		if len(r.NextHops) != 0 && (r.Device != "" || r.Gateway != "") {
			return errors.New("M5_VERIFY_FAILED: mixed singleton/multipath route")
		}
		unsupported := len(r.Encap) > 0 || len(r.Via) > 0 || len(r.Source) > 0 || len(r.TOS) > 0 || len(r.Metrics) > 0
		for _, hop := range r.NextHops {
			unsupported = unsupported || len(hop.Flags) != 0
		}
		for _, flag := range r.Flags {
			unsupported = unsupported || flag != ""
		}
		resolved := !unsupported && family == 4 && table == 254 && typ == 1 && protocol == 186 &&
			resolvedZebraNextHop(r.NHID, r.NHInfo, r.Device, r.Gateway, r.NextHops)
		s.Routes = append(s.Routes, resources.Route{Key: resources.RouteKey{Family: family, Table: table, Metric: r.Metric, Prefix: p.Masked().String(), Gateway: r.Gateway, IfIndex: byName[r.Device], Type: uint8(typ)}, Protocol: uint8(protocol), NextHops: r.NextHops,
			Unsupported: unsupported || len(r.NHID) > 0 || len(r.NHInfo) > 0, BGPNextHopResolved: resolved})
	}
	return nil
}

// The pinned iproute2 detailed JSON emits nh_info and the expanded endpoints
// from the same route read. Accept regular zebra objects with complete
// endpoints, leaving opaque objects and inactive members unknown.
func resolvedZebraNextHop(idRaw, infoRaw json.RawMessage, device, gateway string, hops []resources.NextHop) bool {
	id, err := kernelNumber(idRaw, nil, 0)
	if err != nil || id == 0 || len(infoRaw) == 0 || len(infoRaw) > 4096 {
		return false
	}
	var info struct {
		ID       uint32          `json:"id"`
		Protocol json.RawMessage `json:"protocol"`
		Scope    json.RawMessage `json:"scope"`
		Device   string          `json:"dev"`
		Gateway  string          `json:"gateway"`
		Flags    []string        `json:"flags"`
		Group    []struct {
			ID     uint32 `json:"id"`
			Weight uint16 `json:"weight"`
		} `json:"group"`
	}
	d := json.NewDecoder(bytes.NewReader(infoRaw))
	d.DisallowUnknownFields()
	if d.Decode(&info) != nil || info.ID != id || len(info.Flags) != 0 {
		return false
	}
	protocol, err := kernelNumber(info.Protocol, map[string]uint32{"zebra": 11}, 0)
	if err != nil || protocol != 11 {
		return false
	}
	scope, err := kernelNumber(info.Scope, map[string]uint32{"global": 0, "link": 253}, 255)
	if err != nil {
		return false
	}
	if len(hops) == 0 {
		return scope == 253 && info.Group == nil && device != "" && gateway != "" && info.Device == device && info.Gateway == gateway
	}
	if scope != 0 || info.Device != "" || info.Gateway != "" || len(info.Group) != len(hops) {
		return false
	}
	seen := make(map[uint32]bool, len(hops))
	for i, member := range info.Group {
		weight := max(member.Weight, 1) // iproute2 omits the default weight.
		if member.ID == 0 || member.ID == id || seen[member.ID] || hops[i].Gateway == "" || weight != hops[i].Weight {
			return false
		}
		seen[member.ID] = true
	}
	return true
}
func kernelNumber(raw json.RawMessage, names map[string]uint32, def uint32) (uint32, error) {
	if len(raw) == 0 {
		return def, nil
	}
	if string(raw) == "null" {
		return 0, errors.New("M5_CAPABILITY_UNSUPPORTED: null numeric kernel attribute")
	}
	var n uint32
	if json.Unmarshal(raw, &n) == nil {
		return n, nil
	}
	var name string
	if json.Unmarshal(raw, &name) == nil {
		if n, ok := names[name]; ok {
			return n, nil
		}
		if n, e := strconv.ParseUint(name, 10, 32); e == nil {
			return uint32(n), nil
		}
	}
	return 0, errors.New("M5_CAPABILITY_UNSUPPORTED: iproute2 numeric attribute")
}
