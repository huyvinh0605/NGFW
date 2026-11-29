package frr

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

func statusDecodeError() error { return errors.New("M5_CAPABILITY_UNSUPPORTED: FRR JSON schema") }
func decodeStatus(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > 2<<20 {
		return statusDecodeError()
	}
	if e := json.Unmarshal(raw, out); e != nil {
		return statusDecodeError()
	}
	return nil
}
func statusRecord(id string, generation uint64, now time.Time) domain.NetworkStatusRecord {
	return domain.NetworkStatusRecord{ID: id, Generation: generation, ObservedAt: now}
}
func interfaceIDs(c domain.Config) map[string]string {
	out := map[string]string{}
	for _, i := range c.Interfaces {
		out[i.SystemName] = i.ID
	}
	return out
}
func isIPv4(s string) bool { a, e := netip.ParseAddr(s); return e == nil && a.Is4() && a.String() == s }

func DecodeBGP(raw []byte, c domain.Config, generation uint64, now time.Time) ([]domain.BGPNeighborStatus, error) {
	var data struct {
		RouterID string  `json:"routerId"`
		ASN      *uint32 `json:"as"`
		Peers    map[string]struct {
			RemoteAS   *uint32 `json:"remoteAs"`
			LocalAS    *uint32 `json:"localAs"`
			State      string  `json:"state"`
			UptimeMS   *uint64 `json:"peerUptimeMsec"`
			Accepted   *uint64 `json:"pfxRcd"`
			Advertised *uint64 `json:"pfxSnt"`
		} `json:"peers"`
	}
	if e := decodeStatus(raw, &data); e != nil {
		return nil, e
	}
	if data.ASN == nil || !isIPv4(data.RouterID) || data.Peers == nil || len(data.Peers) > 32 {
		return nil, statusDecodeError()
	}
	if c.NetworkServices == nil || c.NetworkServices.Routing == nil || c.NetworkServices.Routing.BGP == nil {
		return nil, statusDecodeError()
	}
	b := c.NetworkServices.Routing.BGP
	if *data.ASN != b.LocalASN {
		return nil, statusDecodeError()
	}
	rows := []domain.BGPNeighborStatus{}
	for _, n := range b.Neighbors {
		p, ok := data.Peers[n.Address]
		if !ok {
			return nil, statusDecodeError()
		}
		if p.RemoteAS == nil || p.LocalAS == nil || *p.RemoteAS != n.RemoteASN || *p.LocalAS != b.LocalASN || p.State == "" || len(p.State) > 32 || p.Accepted == nil || p.Advertised == nil || *p.Accepted > 4096 || *p.Advertised > 4096 {
			return nil, statusDecodeError()
		}
		uptime := uint64(0)
		if p.UptimeMS != nil {
			uptime = *p.UptimeMS / 1000
		}
		rows = append(rows, domain.BGPNeighborStatus{NetworkStatusRecord: statusRecord(n.ID, generation, now), Address: n.Address, InterfaceID: n.InterfaceID, State: p.State, LocalASN: b.LocalASN, RemoteASN: n.RemoteASN, UptimeSeconds: uptime, AcceptedPrefixes: *p.Accepted, AdvertisedPrefixes: *p.Advertised, Shutdown: n.Shutdown})
	}
	return rows, nil
}

func DecodeOSPFNeighbors(raw []byte, c domain.Config, generation uint64, now time.Time) ([]domain.OSPFNeighborStatus, error) {
	var data struct {
		Neighbors map[string][]struct {
			State     string  `json:"state"`
			Address   string  `json:"address"`
			Interface string  `json:"ifaceName"`
			UptimeMS  *uint64 `json:"upTimeInMsec"`
			DeadMS    *int64  `json:"deadTimeMsecs"`
		} `json:"neighbors"`
	}
	if e := decodeStatus(raw, &data); e != nil {
		return nil, e
	}
	if data.Neighbors == nil || len(data.Neighbors) > 4096 {
		return nil, statusDecodeError()
	}
	ids := interfaceIDs(c)
	areas := map[string]string{}
	if c.NetworkServices != nil && c.NetworkServices.Routing != nil && c.NetworkServices.Routing.OSPF != nil {
		for _, i := range c.NetworkServices.Routing.OSPF.Interfaces {
			areas[i.InterfaceID] = i.Area
		}
	}
	keys := []string{}
	for id := range data.Neighbors {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	out := []domain.OSPFNeighborStatus{}
	for _, id := range keys {
		if !isIPv4(id) {
			return nil, statusDecodeError()
		}
		for _, n := range data.Neighbors[id] {
			system, _, _ := strings.Cut(n.Interface, ":")
			iface := ids[system]
			if iface == "" || areas[iface] == "" || n.State == "" || len(n.State) > 32 || !isIPv4(n.Address) || n.UptimeMS == nil || n.DeadMS == nil || *n.DeadMS < 0 {
				return nil, statusDecodeError()
			}
			out = append(out, domain.OSPFNeighborStatus{NetworkStatusRecord: statusRecord(id+"/"+iface, generation, now), RouterID: id, Address: n.Address, InterfaceID: iface, Area: areas[iface], State: n.State, DeadRemainingMS: *n.DeadMS, UptimeSeconds: *n.UptimeMS / 1000})
			if len(out) > 4096 {
				return nil, statusDecodeError()
			}
		}
	}
	return out, nil
}
func DecodeOSPFInterfaces(raw []byte, c domain.Config, generation uint64, now time.Time) ([]domain.OSPFInterfaceStatus, error) {
	var data struct {
		Interfaces map[string]struct {
			Enabled     *bool   `json:"ospfEnabled"`
			Area        string  `json:"area"`
			State       string  `json:"state"`
			NetworkType string  `json:"networkType"`
			Cost        *uint16 `json:"cost"`
			Neighbors   *uint32 `json:"nbrCount"`
			Passive     *bool   `json:"timerPassiveIface"`
		} `json:"interfaces"`
	}
	if e := decodeStatus(raw, &data); e != nil {
		return nil, e
	}
	if data.Interfaces == nil || len(data.Interfaces) > 32 {
		return nil, statusDecodeError()
	}
	ids := interfaceIDs(c)
	keys := []string{}
	for name := range data.Interfaces {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	out := []domain.OSPFInterfaceStatus{}
	for _, name := range keys {
		i := data.Interfaces[name]
		if i.Enabled == nil {
			return nil, statusDecodeError()
		}
		if !*i.Enabled {
			continue
		}
		id := ids[name]
		if id == "" || i.Area == "" || i.State == "" || i.NetworkType == "" || i.Cost == nil || i.Neighbors == nil || *i.Neighbors > 4096 {
			return nil, statusDecodeError()
		}
		passive := i.Passive != nil && *i.Passive
		out = append(out, domain.OSPFInterfaceStatus{NetworkStatusRecord: statusRecord(id, generation, now), InterfaceID: id, Area: i.Area, State: i.State, NetworkType: i.NetworkType, Cost: *i.Cost, NeighborCount: *i.Neighbors, Passive: passive})
	}
	return out, nil
}
func DecodeBFD(raw []byte, c domain.Config, generation uint64, now time.Time) ([]domain.BFDPeerStatus, error) {
	var data []struct {
		Address    string  `json:"peer"`
		Local      string  `json:"local"`
		Interface  string  `json:"interface"`
		VRF        string  `json:"vrf"`
		State      string  `json:"status"`
		Transmit   *uint32 `json:"transmit-interval"`
		Receive    *uint32 `json:"receive-interval"`
		Multiplier *uint8  `json:"detect-multiplier"`
	}
	if e := decodeStatus(raw, &data); e != nil {
		return nil, e
	}
	if data == nil || len(data) > 128 {
		return nil, statusDecodeError()
	}
	ids := interfaceIDs(c)
	out := []domain.BFDPeerStatus{}
	for _, p := range data {
		if p.VRF != "" && p.VRF != "default" {
			return nil, statusDecodeError()
		}
		id := ids[p.Interface]
		reason := ""
		if p.Local == "" || p.Interface == "" {
			// FRR 8.4.4 can omit both fields for a BGP-created BFD session.
			// Correlate only an unambiguous configured endpoint, never infer
			// an interface from arbitrary learned routes or peer address alone.
			var ok bool
			id, p.Local, ok = configuredBFDEndpoint(c, p.Address, p.Local, p.Interface)
			if !ok {
				return nil, statusDecodeError()
			}
			reason = "ENDPOINT_FROM_CONFIG"
		}
		if id == "" || !isIPv4(p.Address) || !isIPv4(p.Local) || p.Transmit == nil || p.Receive == nil || p.Multiplier == nil || (p.State != "up" && p.State != "down" && p.State != "init" && p.State != "admin-down") {
			return nil, statusDecodeError()
		}
		record := statusRecord(id+"/"+p.Local+"/"+p.Address, generation, now)
		record.Reason = reason
		out = append(out, domain.BFDPeerStatus{NetworkStatusRecord: record, Address: p.Address, LocalAddress: p.Local, InterfaceID: id, State: strings.ToUpper(p.State), TransmitMS: *p.Transmit, ReceiveMS: *p.Receive, Multiplier: *p.Multiplier})
	}
	return out, nil
}

func configuredBFDEndpoint(c domain.Config, address, local, system string) (string, string, bool) {
	if c.NetworkServices == nil || c.NetworkServices.Routing == nil || !isIPv4(address) {
		return "", "", false
	}
	ids := interfaceIDs(c)
	if system != "" && ids[system] == "" {
		return "", "", false
	}
	knownIDs := map[string]bool{}
	for _, id := range ids {
		knownIDs[id] = id != ""
	}
	type endpoint struct{ iface, local string }
	matches := map[endpoint]bool{}
	add := func(remote, source, iface string) {
		if remote == address && isIPv4(source) && knownIDs[iface] && (local == "" || local == source) && (system == "" || ids[system] == iface) {
			matches[endpoint{iface, source}] = true
		}
	}
	r := c.NetworkServices.Routing
	for _, p := range r.BFD.Peers {
		add(p.Address, p.LocalAddress, p.InterfaceID)
	}
	if r.BGP != nil && r.BGP.Enabled {
		for _, n := range r.BGP.Neighbors {
			if !n.Shutdown && n.BFDProfileID != "" {
				add(n.Address, n.UpdateSource, n.InterfaceID)
			}
		}
	}
	if len(matches) == 1 {
		for p := range matches {
			return p.iface, p.local, true
		}
	}
	return "", "", false
}
func DecodeRoutes(raw []byte, c domain.Config, generation uint64, now time.Time) ([]domain.RouteStatus, error) {
	var data map[string][]struct {
		Prefix    string  `json:"prefix"`
		Protocol  string  `json:"protocol"`
		Table     *uint32 `json:"table"`
		Metric    *uint32 `json:"metric"`
		Selected  bool    `json:"selected"`
		Installed bool    `json:"installed"`
		NextHops  []struct {
			Gateway   string `json:"ip"`
			Interface string `json:"interfaceName"`
			Active    bool   `json:"active"`
			Weight    uint16 `json:"weight"`
		} `json:"nexthops"`
	}
	if e := decodeStatus(raw, &data); e != nil {
		return nil, e
	}
	if data == nil || len(data) > 4096 {
		return nil, statusDecodeError()
	}
	ids := interfaceIDs(c)
	keys := []string{}
	for p := range data {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	out := []domain.RouteStatus{}
	for _, prefix := range keys {
		p, e := netip.ParsePrefix(prefix)
		if e != nil || !p.Addr().Is4() || p.Masked().String() != prefix {
			return nil, statusDecodeError()
		}
		for j, r := range data[prefix] {
			if r.Prefix != prefix || r.Protocol == "" || len(r.Protocol) > 32 || r.Table == nil || r.Metric == nil || len(r.NextHops) > 8 {
				return nil, statusDecodeError()
			}
			source, owner := "UNKNOWN", "OBSERVED_ONLY"
			switch r.Protocol {
			case "bgp":
				source = "BGP"
				owner = "EXTERNAL_DAEMON_MANAGED"
			case "ospf":
				source = "OSPF"
				owner = "EXTERNAL_DAEMON_MANAGED"
			case "connected":
				source = "KERNEL_CONNECTED"
				owner = "KERNEL_RUNTIME"
			}
			row := domain.RouteStatus{NetworkStatusRecord: statusRecord(fmt.Sprintf("%s/%s/%d", prefix, r.Protocol, j), generation, now), Prefix: prefix, Protocol: r.Protocol, Source: source, Owner: owner, Table: *r.Table, Metric: *r.Metric, MetricReported: true, Selected: r.Selected, Installed: r.Installed, Nexthops: []domain.NextHopStatus{}}
			// A native "kernel" row is not sufficient evidence of M1 ownership.
			// Correlation with the exact protocol+manifest claim is a separate step.
			for _, n := range r.NextHops {
				if n.Gateway != "" && !isIPv4(n.Gateway) {
					return nil, statusDecodeError()
				}
				weight := n.Weight
				if weight == 0 {
					weight = 1
				}
				row.Nexthops = append(row.Nexthops, domain.NextHopStatus{Gateway: n.Gateway, InterfaceID: ids[n.Interface], Active: n.Active, Weight: weight})
			}
			if len(row.Nexthops) == 1 {
				row.Gateway = row.Nexthops[0].Gateway
				row.InterfaceID = row.Nexthops[0].InterfaceID
			}
			out = append(out, row)
			if len(out) > 4096 {
				return nil, statusDecodeError()
			}
		}
	}
	return out, nil
}
