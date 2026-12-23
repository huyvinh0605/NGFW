package domain

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
)

// NetworkServicesReadError carries a public, bounded code, never vendor output.
type NetworkServicesReadError string

func (e NetworkServicesReadError) Error() string     { return string(e) }
func (e NetworkServicesReadError) ErrorCode() string { return string(e) }

const (
	ErrNetworkServicesUnsupported NetworkServicesReadError = "M5_CAPABILITY_UNSUPPORTED"
	ErrNetworkStatusQuery         NetworkServicesReadError = "M5_FIELD_INVALID"
	ErrNetworkStatusUnavailable   NetworkServicesReadError = "M5_TOOL_UNAVAILABLE"
	ErrNetworkCursorExpired       NetworkServicesReadError = "CURSOR_EXPIRED"
	ErrNetworkStatusCapacity      NetworkServicesReadError = "RESOURCE_EXHAUSTED"
	NetworkStatusDefaultPage                               = 50
	NetworkStatusMaxPage                                   = 200
)

var networkStatusID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)

// NormalizeNetworkStatusQuery is shared by HTTP, IPC and the engine cache. No
// field can become a CLI fragment. A peer RIB view requires a configured peer ID;
// the cache must contain that exact peer view, not a generic aggregate RIB.
func NormalizeNetworkStatusQuery(q NetworkStatusQuery) (NetworkStatusQuery, error) {
	if q.Limit == 0 {
		q.Limit = NetworkStatusDefaultPage
	}
	if q.Limit < 1 || q.Limit > NetworkStatusMaxPage || len(q.Cursor) > 1024 {
		return q, ErrNetworkStatusQuery
	}
	if q.View == "" {
		switch q.Subsystem {
		case "routing", "load-balancer":
			q.View = "summary"
		case "wan":
			q.View = "paths"
		case "ha":
			q.View = "groups"
		}
	}
	valid := false
	switch q.Subsystem {
	case "routing":
		switch q.View {
		case "summary", "ospf-neighbors", "ospf-interfaces", "routes", "bgp-neighbors", "bgp-accepted", "bgp-advertised", "bgp-received", "bfd":
			valid = true
		}
	case "load-balancer":
		valid = q.View == "summary" || q.View == "services" || q.View == "backends" || q.View == "servers"
	case "wan":
		valid = q.View == "paths"
	case "ha":
		valid = q.View == "groups"
	}
	if !valid || (q.View == "summary" && q.Filter != "") {
		return q, ErrNetworkStatusQuery
	}
	if NetworkStatusPeerView(q.View) {
		if !networkStatusID.MatchString(q.Filter) {
			return q, ErrNetworkStatusQuery
		}
	} else if q.Filter != "" {
		if q.Subsystem == "routing" && q.View == "routes" {
			p, err := netip.ParsePrefix(q.Filter)
			if err != nil || !p.Addr().Is4() || p.Masked().String() != q.Filter {
				return q, ErrNetworkStatusQuery
			}
		} else if !networkStatusID.MatchString(q.Filter) {
			return q, ErrNetworkStatusQuery
		}
	}
	return q, nil
}

func NetworkStatusPeerView(view string) bool {
	return view == "bgp-accepted" || view == "bgp-advertised" || view == "bgp-received"
}

func NetworkStatusViewKind(view string) string {
	switch view {
	case "ospf-neighbors":
		return "ospf_neighbor"
	case "ospf-interfaces":
		return "ospf_interface"
	case "bgp-neighbors":
		return "bgp_neighbor"
	case "bfd":
		return "bfd_peer"
	case "routes", "bgp-accepted", "bgp-advertised", "bgp-received":
		return "route"
	case "services":
		return "lb_service"
	case "backends":
		return "lb_backend"
	case "servers":
		return "lb_server"
	case "paths":
		return "wan_path"
	case "groups":
		return "vrrp_group"
	}
	return ""
}

func ValidateNetworkServicesCapabilities(v NetworkServicesCapabilities) error {
	if v.Schema != NetworkServicesSchema || len(v.Supported) > 64 || len(v.Available) > 64 || len(v.ComponentVersions) > 16 || len(v.Limits) > 64 || len(v.UnavailableReasons) > 32 || len(v.ProfileDigest) > 128 || (v.ConfigMutationTimeoutMS != 0 && v.ConfigMutationTimeoutMS != 190000) {
		return ErrNetworkServicesUnsupported
	}
	supported := map[string]bool{}
	for _, item := range v.Supported {
		if item == "" || len(item) > 96 || supported[item] {
			return ErrNetworkServicesUnsupported
		}
		supported[item] = true
	}
	available := map[string]bool{}
	for _, item := range v.Available {
		if !supported[item] || available[item] {
			return ErrNetworkServicesUnsupported
		}
		available[item] = true
	}
	if !v.Probed && (len(v.Available) != 0 || len(v.ComponentVersions) != 0 || v.ProfileDigest != "" || v.ProductionReady) {
		return ErrNetworkServicesUnsupported
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > 16<<10 {
		return ErrNetworkServicesUnsupported
	}
	return nil
}

func ValidateNetworkStatusPage(query NetworkStatusQuery, p NetworkStatusPage) error {
	q, err := NormalizeNetworkStatusQuery(query)
	if err != nil {
		return err
	}
	id, err := hex.DecodeString(p.SnapshotID)
	if err != nil || len(id) != 32 || p.Schema != NetworkServicesSchema || p.Subsystem != q.Subsystem || len(p.Items) > q.Limit || p.Generation == 0 || p.SnapshotTime.IsZero() || len(p.NextCursor) > 1024 || p.HasMore != (p.NextCursor != "") || (p.HasMore && len(p.Items) != q.Limit) {
		return ErrNetworkStatusUnavailable
	}
	switch p.Status.State {
	case "DISABLED", "STARTING", "READY", "DEGRADED", "RECOVERY_REQUIRED", "UNKNOWN":
	default:
		return ErrNetworkStatusUnavailable
	}
	if len(p.Status.ReasonCode) > 128 {
		return ErrNetworkStatusUnavailable
	}
	seen := map[string]bool{}
	for _, item := range p.Items {
		r := item.Record()
		if r == nil || item.Kind != NetworkStatusViewKind(q.View) || r.Generation != p.Generation || r.ID == "" || len(r.ID) > 192 || seen[r.ID] || r.ObservedAt.IsZero() || r.ObservedAt.After(p.SnapshotTime) {
			return ErrNetworkStatusUnavailable
		}
		seen[r.ID] = true
		if q.View == "routes" && q.Filter != "" && item.Route.Prefix != q.Filter {
			return ErrNetworkStatusUnavailable
		}
		if NetworkStatusPeerView(q.View) {
			source := map[string]string{"bgp-accepted": "BGP_ACCEPTED", "bgp-advertised": "BGP_ADVERTISED", "bgp-received": "BGP_RECEIVED"}[q.View]
			if item.Route.Source != source {
				return ErrNetworkStatusUnavailable
			}
		}
		raw, err := json.Marshal(item)
		if err != nil || len(raw) > 8<<10 {
			return ErrNetworkStatusUnavailable
		}
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > 2<<20 {
		return ErrNetworkStatusUnavailable
	}
	return nil
}

// Record is nil for an invalid tagged union. Callers must validate first.
func (v NetworkStatusItem) Record() *NetworkStatusRecord {
	if v.Validate() != nil {
		return nil
	}
	switch v.Kind {
	case "ospf_neighbor":
		return &v.OSPFNeighbor.NetworkStatusRecord
	case "ospf_interface":
		return &v.OSPFInterface.NetworkStatusRecord
	case "bgp_neighbor":
		return &v.BGPNeighbor.NetworkStatusRecord
	case "bfd_peer":
		return &v.BFDPeer.NetworkStatusRecord
	case "route":
		return &v.Route.NetworkStatusRecord
	case "lb_service":
		return &v.LBService.NetworkStatusRecord
	case "lb_backend":
		return &v.LBBackend.NetworkStatusRecord
	case "lb_server":
		return &v.LBServer.NetworkStatusRecord
	case "wan_path":
		return &v.WANPath.NetworkStatusRecord
	case "vrrp_group":
		return &v.VRRPGroup.NetworkStatusRecord
	}
	return nil
}
