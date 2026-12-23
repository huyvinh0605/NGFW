package frr

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func validateQuery(q domain.RoutingQuery) error {
	switch q.View {
	case "", "summary", "ospf-neighbors", "ospf-interfaces", "routes", "bgp-neighbors", "bgp-accepted", "bgp-advertised", "bgp-received", "bfd":
	default:
		return backendError("STATUS", ns.ErrValidation, nil)
	}
	if q.Limit < 0 || q.Limit > 4096 || len(q.PeerID) > 48 {
		return backendError("STATUS", ns.ErrValidation, nil)
	}
	if q.Prefix != "" {
		p, e := netip.ParsePrefix(q.Prefix)
		if e != nil || !p.Addr().Is4() || p.Masked().String() != q.Prefix {
			return backendError("STATUS", ns.ErrValidation, nil)
		}
	}
	if strings.HasPrefix(q.View, "bgp-") && q.View != "bgp-neighbors" {
		if q.PeerID == "" {
			return backendError("STATUS", ns.ErrValidation, nil)
		}
	} else if q.PeerID != "" {
		return backendError("STATUS", ns.ErrValidation, nil)
	}
	return nil
}
func (b *Backend) show(ctx context.Context, command string) ([]byte, error) {
	r, e := b.opts.Runner.Run(ctx, ex.Command{Tool: ex.VTYSH, Phase: ex.Status, Args: []string{"--config_dir", configDir, "--vty_socket", socketDir, "-c", command}, SecretOutput: true})
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr {
		return nil, backendError("STATUS", ns.ErrUnavailable, e)
	}
	return r.Stdout, nil
}
func (b *Backend) Status(ctx context.Context, q domain.RoutingQuery) (domain.RoutingStatus, error) {
	if e := validateQuery(q); e != nil {
		return domain.RoutingStatus{}, e
	}
	if e := ctx.Err(); e != nil {
		return domain.RoutingStatus{}, e
	}
	// A status deadline must also bound lock acquisition during a reload.
	// Readers use the shared cache; a busy collection is retried next cycle.
	if !b.mu.TryLock() {
		return domain.RoutingStatus{}, backendError("STATUS", "M5_STATUS_BUSY", nil)
	}
	defer b.mu.Unlock()
	out := domain.RoutingStatus{Subsystem: domain.SubsystemStatus{State: "DISABLED"}, OSPFNeighbors: []domain.OSPFNeighborStatus{}, Interfaces: []domain.OSPFInterfaceStatus{}, BGPNeighbors: []domain.BGPNeighborStatus{}, BFD: []domain.BFDPeerStatus{}, Routes: []domain.RouteStatus{}}
	// A status read never loads a manifest, probes packages, creates a directory
	// or starts an inactive feature. Explicit Snapshot/Restore owns recovery.
	if b.active == nil || !b.active.snapshot.WasEnabled {
		return out, nil
	}
	out.Generation = uint64(b.active.snapshot.Generation)
	out.Subsystem = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: "M5_STATUS_STALE"}
	if b.uncertain {
		out.Subsystem.ReasonCode = ns.ErrRecovery
		return out, nil
	}
	c := b.active.intent
	s := b.active.snapshot
	now := b.opts.Clock.Now()
	r := c.NetworkServices.Routing
	var e error
	read := func(command string, decode func([]byte) error) error {
		raw, err := b.show(ctx, command)
		if err != nil {
			return err
		}
		return decode(raw)
	}
	view := q.View
	if view == "" {
		view = "summary"
	}
	if view == "summary" || view == "ospf-neighbors" {
		if r.OSPF != nil && r.OSPF.Enabled {
			e = read("show ip ospf neighbor json", func(raw []byte) error {
				out.OSPFNeighbors, e = DecodeOSPFNeighbors(raw, c, uint64(s.Generation), now)
				return e
			})
			if e != nil {
				return out, e
			}
		}
	}
	if view == "summary" || view == "ospf-interfaces" {
		if r.OSPF != nil && r.OSPF.Enabled {
			e = read("show ip ospf interface json", func(raw []byte) error {
				out.Interfaces, e = DecodeOSPFInterfaces(raw, c, uint64(s.Generation), now)
				return e
			})
			if e != nil {
				return out, e
			}
		}
	}
	if view == "summary" || view == "bgp-neighbors" {
		if r.BGP != nil && r.BGP.Enabled {
			e = read("show bgp ipv4 unicast summary json", func(raw []byte) error { out.BGPNeighbors, e = DecodeBGP(raw, c, uint64(s.Generation), now); return e })
			if e != nil {
				return out, e
			}
		}
	}
	if view == "summary" || view == "bfd" {
		if r.BFD.Enabled {
			e = read("show bfd peers json", func(raw []byte) error { out.BFD, e = DecodeBFD(raw, c, uint64(s.Generation), now); return e })
			if e != nil {
				return out, e
			}
		}
	}
	if view == "summary" || view == "routes" {
		e = read("show ip route json", func(raw []byte) error { out.Routes, e = DecodeRoutes(raw, c, uint64(s.Generation), now); return e })
		if e != nil {
			return out, e
		}
	}
	if strings.HasPrefix(view, "bgp-") && view != "bgp-neighbors" {
		var peer *domain.BGPNeighbor
		if r.BGP != nil {
			for i := range r.BGP.Neighbors {
				if r.BGP.Neighbors[i].ID == q.PeerID {
					peer = &r.BGP.Neighbors[i]
				}
			}
		}
		if peer == nil || !isIPv4(peer.Address) {
			return out, backendError("STATUS", "M5_REFERENCE_MISSING", nil)
		}
		if view == "bgp-received" && !peer.AF.RetainReceivedRoutes {
			return out, backendError("STATUS", ns.ErrUnsupported, nil)
		}
		suffix := map[string]string{"bgp-accepted": "routes", "bgp-advertised": "advertised-routes", "bgp-received": "received-routes"}[view]
		e = read("show bgp ipv4 unicast neighbors "+peer.Address+" "+suffix+" json", func(raw []byte) error {
			out.Routes, e = DecodePeerRoutes(raw, view, peer.ID, uint64(s.Generation), now)
			return e
		})
		if e != nil {
			return out, e
		}
	}
	if q.Prefix != "" {
		keep := out.Routes[:0]
		for _, row := range out.Routes {
			if row.Prefix == q.Prefix {
				keep = append(keep, row)
			}
		}
		out.Routes = keep
	}
	// Paging is the coordinator's job. Never return silently incomplete native
	// data as a complete view; explicit limits smaller than a result fail closed.
	if q.Limit > 0 && len(out.OSPFNeighbors)+len(out.Interfaces)+len(out.BGPNeighbors)+len(out.BFD)+len(out.Routes) > q.Limit {
		return out, backendError("STATUS", "M5_OUTPUT_LIMIT", nil)
	}
	out.Subsystem = domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, State: "UNKNOWN", ReasonCode: "PARTIAL_VIEW"}
	if view == "summary" {
		out.Subsystem.Operational = true
		out.Subsystem.State = "HEALTHY"
		out.Subsystem.ReasonCode = ""
		for _, n := range out.BGPNeighbors {
			if !n.Shutdown && n.State != "Established" {
				out.Subsystem.Operational = false
			}
		}
		for _, p := range out.BFD {
			if p.State != "UP" {
				out.Subsystem.Operational = false
			}
		}
		for _, i := range out.Interfaces {
			if !i.Passive {
				full := false
				for _, n := range out.OSPFNeighbors {
					if n.InterfaceID == i.InterfaceID && strings.HasPrefix(n.State, "Full") {
						full = true
					}
				}
				if !full {
					out.Subsystem.Operational = false
				}
			}
		}
		if r.OSPF != nil && r.OSPF.Enabled {
			for _, wanted := range r.OSPF.Interfaces {
				found := false
				for _, observed := range out.Interfaces {
					if observed.InterfaceID == wanted.InterfaceID && observed.Area == wanted.Area {
						found = true
					}
				}
				if !found {
					out.Subsystem.Operational = false
				}
			}
		}
		if r.BFD.Enabled {
			for _, wanted := range r.BFD.Peers {
				found := false
				for _, observed := range out.BFD {
					if observed.InterfaceID == wanted.InterfaceID && observed.Address == wanted.Address && observed.LocalAddress == wanted.LocalAddress && observed.State == "UP" {
						found = true
					}
				}
				if !found {
					out.Subsystem.Operational = false
				}
			}
		}
		if !out.Subsystem.Operational {
			out.Subsystem.State = "DEGRADED"
			out.Subsystem.ReasonCode = "M5_PEER_NOT_READY"
		}
	}
	return out, nil
}

// Accepted RIB and advertised/received sets are not evidence of a kernel FIB
// installation. The selected/installed flags intentionally remain false here.
func DecodePeerRoutes(raw []byte, view, peerID string, generation uint64, now time.Time) ([]domain.RouteStatus, error) {
	var root map[string]json.RawMessage
	if e := decodeStatus(raw, &root); e != nil {
		return nil, e
	}
	key := map[string]string{"bgp-accepted": "routes", "bgp-advertised": "advertisedRoutes", "bgp-received": "receivedRoutes"}[view]
	if key == "" || root[key] == nil {
		return nil, statusDecodeError()
	}
	var items map[string]json.RawMessage
	if e := json.Unmarshal(root[key], &items); e != nil || items == nil || len(items) > 4096 {
		return nil, statusDecodeError()
	}
	keys := []string{}
	for p := range items {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	out := []domain.RouteStatus{}
	for _, p := range keys {
		prefix, e := netip.ParsePrefix(p)
		if e != nil || !prefix.Addr().Is4() || prefix.Masked().String() != p {
			return nil, statusDecodeError()
		}
		values := []json.RawMessage{items[p]}
		if view == "bgp-accepted" {
			if e = json.Unmarshal(items[p], &values); e != nil || len(values) == 0 || len(values) > 8 {
				return nil, statusDecodeError()
			}
		}
		for j, value := range values {
			var row struct {
				Network  string  `json:"network"`
				Metric   *uint32 `json:"metric"`
				NextHop  string  `json:"nextHop"`
				Nexthops []struct {
					IP   string `json:"ip"`
					Used bool   `json:"used"`
				} `json:"nexthops"`
			}
			if e = json.Unmarshal(value, &row); e != nil || row.Network != p || len(row.Nexthops) > 8 {
				return nil, statusDecodeError()
			}
			hops := []domain.NextHopStatus{}
			if view == "bgp-accepted" {
				for _, h := range row.Nexthops {
					if !isIPv4(h.IP) {
						return nil, statusDecodeError()
					}
					hops = append(hops, domain.NextHopStatus{Gateway: h.IP, Weight: 1, Active: h.Used})
				}
			} else {
				if !isIPv4(row.NextHop) {
					return nil, statusDecodeError()
				}
				hops = append(hops, domain.NextHopStatus{Gateway: row.NextHop, Weight: 1})
			}
			metric := uint32(0)
			record := statusRecord(fmt.Sprintf("%s/%s/%s/%d", peerID, view, p, j), generation, now)
			if row.Metric != nil {
				metric = *row.Metric
			} else {
				record.Reason = "MED_NOT_REPORTED"
			}
			out = append(out, domain.RouteStatus{NetworkStatusRecord: record, Prefix: p, Protocol: "bgp", Owner: "EXTERNAL_DAEMON_MANAGED", Source: strings.ToUpper(strings.ReplaceAll(view, "-", "_")), Metric: metric, MetricReported: row.Metric != nil, Nexthops: hops})
			if len(out) > 4096 {
				return nil, statusDecodeError()
			}
		}
	}
	return out, nil
}
