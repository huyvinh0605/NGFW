package domain

import (
	"encoding/json"
	"errors"
	"time"
)

type NetworkStatusRecord struct {
	ID         string    `json:"id"`
	Generation uint64    `json:"generation"`
	ObservedAt time.Time `json:"observed_at"`
	Stale      bool      `json:"stale"`
	Reason     string    `json:"reason"`
}
type SubsystemStatus struct {
	Configured  bool   `json:"configured"`
	Reachable   bool   `json:"reachable"`
	Applied     bool   `json:"applied"`
	Operational bool   `json:"operational"`
	State       string `json:"state"`
	ReasonCode  string `json:"reason_code"`
}
type OSPFNeighborStatus struct {
	NetworkStatusRecord
	RouterID        string `json:"router_id"`
	Address         string `json:"address"`
	InterfaceID     string `json:"interface_id"`
	Area            string `json:"area"`
	State           string `json:"state"`
	DeadRemainingMS int64  `json:"dead_remaining_ms"`
	UptimeSeconds   uint64 `json:"uptime_seconds"`
}
type OSPFInterfaceStatus struct {
	NetworkStatusRecord
	InterfaceID   string `json:"interface_id"`
	Area          string `json:"area"`
	State         string `json:"state"`
	NetworkType   string `json:"network_type"`
	Passive       bool   `json:"passive"`
	Cost          uint16 `json:"cost"`
	NeighborCount uint32 `json:"neighbor_count"`
}
type BGPNeighborStatus struct {
	NetworkStatusRecord
	Address            string  `json:"address"`
	InterfaceID        string  `json:"interface_id"`
	State              string  `json:"state"`
	LocalASN           uint32  `json:"local_asn"`
	RemoteASN          uint32  `json:"remote_asn"`
	UptimeSeconds      uint64  `json:"uptime_seconds"`
	AcceptedPrefixes   uint64  `json:"accepted_prefixes"`
	AdvertisedPrefixes uint64  `json:"advertised_prefixes"`
	ReceivedPrefixes   *uint64 `json:"received_prefixes"`
	Shutdown           bool    `json:"shutdown"`
}
type BFDPeerStatus struct {
	NetworkStatusRecord
	LocalAddress   string    `json:"local_address"`
	Address        string    `json:"address"`
	InterfaceID    string    `json:"interface_id"`
	State          string    `json:"state"`
	TransmitMS     uint32    `json:"transmit_ms"`
	ReceiveMS      uint32    `json:"receive_ms"`
	Multiplier     uint8     `json:"multiplier"`
	LastTransition time.Time `json:"last_transition"`
}
type NextHopStatus struct {
	Gateway     string `json:"gateway"`
	InterfaceID string `json:"interface_id"`
	Weight      uint16 `json:"weight"`
	Active      bool   `json:"active"`
}
type RouteStatus struct {
	NetworkStatusRecord
	Prefix         string          `json:"prefix"`
	Protocol       string          `json:"protocol"`
	Owner          string          `json:"owner"`
	InterfaceID    string          `json:"interface_id"`
	Gateway        string          `json:"gateway"`
	Table          uint32          `json:"table"`
	Metric         uint32          `json:"metric"`
	MetricReported bool            `json:"metric_reported"`
	Selected       bool            `json:"selected"`
	Installed      bool            `json:"installed"`
	Nexthops       []NextHopStatus `json:"nexthops"`
	Source         string          `json:"source"`
}
type RoutingStatus struct {
	Generation    uint64                `json:"generation"`
	Subsystem     SubsystemStatus       `json:"subsystem"`
	OSPFNeighbors []OSPFNeighborStatus  `json:"ospf_neighbors"`
	BGPNeighbors  []BGPNeighborStatus   `json:"bgp_neighbors"`
	Interfaces    []OSPFInterfaceStatus `json:"interfaces"`
	BFD           []BFDPeerStatus       `json:"bfd"`
	Routes        []RouteStatus         `json:"routes"`
}
type LBServiceStatus struct {
	NetworkStatusRecord
	ListenAddress     string `json:"listen_address"`
	Mode              string `json:"mode"`
	State             string `json:"state"`
	InspectionMode    string `json:"inspection_mode"`
	Port              uint16 `json:"port"`
	ActiveConnections uint64 `json:"active_connections"`
	TotalConnections  uint64 `json:"total_connections"`
	Requests          uint64 `json:"requests"`
}
type LBBackendStatus struct {
	NetworkStatusRecord
	State             string `json:"state"`
	Algorithm         string `json:"algorithm"`
	AvailableServers  uint32 `json:"available_servers"`
	ActiveConnections uint64 `json:"active_connections"`
}
type LBServerStatus struct {
	NetworkStatusRecord
	BackendID         string    `json:"backend_id"`
	Address           string    `json:"address"`
	Health            string    `json:"health"`
	Port              uint16    `json:"port"`
	ActiveConnections uint64    `json:"active_connections"`
	TotalConnections  uint64    `json:"total_connections"`
	LastChange        time.Time `json:"last_change"`
}
type LoadBalancerStatus struct {
	Subsystem SubsystemStatus   `json:"subsystem"`
	Services  []LBServiceStatus `json:"services"`
	Backends  []LBBackendStatus `json:"backends"`
	Servers   []LBServerStatus  `json:"servers"`
}
type WANPathStatus struct {
	NetworkStatusRecord
	InterfaceID          string    `json:"interface_id"`
	NeighborID           string    `json:"neighbor_id"`
	BGPState             string    `json:"bgp_state"`
	BFDState             string    `json:"bfd_state"`
	ProbeState           string    `json:"probe_state"`
	ProbeReason          string    `json:"probe_reason"`
	ProbeObservedAt      time.Time `json:"probe_observed_at"`
	Selected             bool      `json:"selected"`
	SelectionKnown       bool      `json:"selection_known"`
	SelectedPrefixes     []string  `json:"selected_prefixes"`
	ConsecutiveSuccesses uint32    `json:"consecutive_successes"`
	ConsecutiveFailures  uint32    `json:"consecutive_failures"`
	Successes            uint64    `json:"successes"`
	Failures             uint64    `json:"failures"`
	LastTransition       time.Time `json:"last_transition"`
}
type WANStatus struct {
	Subsystem SubsystemStatus `json:"subsystem"`
	Mode      string          `json:"mode"`
	Paths     []WANPathStatus `json:"paths"`
}
type VRRPGroupStatus struct {
	NetworkStatusRecord
	InterfaceID    string     `json:"interface_id"`
	State          string     `json:"state"`
	VRID           uint8      `json:"vrid"`
	Priority       uint8      `json:"priority"`
	Addresses      []string   `json:"addresses"`
	VIPPresent     bool       `json:"vip_present"`
	LastTransition *time.Time `json:"last_transition"`
	EvidenceSource string     `json:"evidence_source"`
}
type HAStatus struct {
	Subsystem SubsystemStatus   `json:"subsystem"`
	Groups    []VRRPGroupStatus `json:"groups"`
}
type NetworkServicesCapabilities struct {
	Schema                  uint16            `json:"schema"`
	Supported               []string          `json:"supported"`
	Available               []string          `json:"available"`
	Probed                  bool              `json:"probed"`
	ComponentVersions       map[string]string `json:"component_versions"`
	ProfileDigest           string            `json:"profile_digest"`
	Limits                  map[string]uint64 `json:"limits"`
	ConfigMutationTimeoutMS uint32            `json:"config_mutation_timeout_ms"`
	UnavailableReasons      []string          `json:"unavailable_reasons"`
	ProductionReady         bool              `json:"production_ready"`
}
type NetworkStatusQuery struct {
	Subsystem string `json:"subsystem"`
	View      string `json:"view"`
	Filter    string `json:"filter,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}
type RoutingQuery struct {
	View   string `json:"view"`
	PeerID string `json:"peer_id,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}
type NetworkStatusPage struct {
	Schema       uint16              `json:"schema"`
	Subsystem    string              `json:"subsystem"`
	Status       SubsystemStatus     `json:"status"`
	Generation   uint64              `json:"generation"`
	SnapshotID   string              `json:"snapshot_id"`
	SnapshotTime time.Time           `json:"snapshot_time"`
	Items        []NetworkStatusItem `json:"items"`
	NextCursor   string              `json:"next_cursor,omitempty"`
	HasMore      bool                `json:"has_more"`
	Truncated    bool                `json:"truncated"`
}
type NetworkStatusItem struct {
	Kind          string               `json:"kind"`
	OSPFNeighbor  *OSPFNeighborStatus  `json:"ospf_neighbor,omitempty"`
	OSPFInterface *OSPFInterfaceStatus `json:"ospf_interface,omitempty"`
	BGPNeighbor   *BGPNeighborStatus   `json:"bgp_neighbor,omitempty"`
	BFDPeer       *BFDPeerStatus       `json:"bfd_peer,omitempty"`
	Route         *RouteStatus         `json:"route,omitempty"`
	LBService     *LBServiceStatus     `json:"lb_service,omitempty"`
	LBBackend     *LBBackendStatus     `json:"lb_backend,omitempty"`
	LBServer      *LBServerStatus      `json:"lb_server,omitempty"`
	WANPath       *WANPathStatus       `json:"wan_path,omitempty"`
	VRRPGroup     *VRRPGroupStatus     `json:"vrrp_group,omitempty"`
}

func (v NetworkStatusItem) Validate() error {
	kinds := []string{"ospf_neighbor", "ospf_interface", "bgp_neighbor", "bfd_peer", "route", "lb_service", "lb_backend", "lb_server", "wan_path", "vrrp_group"}
	present := []bool{v.OSPFNeighbor != nil, v.OSPFInterface != nil, v.BGPNeighbor != nil, v.BFDPeer != nil, v.Route != nil, v.LBService != nil, v.LBBackend != nil, v.LBServer != nil, v.WANPath != nil, v.VRRPGroup != nil}
	count := 0
	match := false
	for i, p := range present {
		if p {
			count++
			match = match || v.Kind == kinds[i]
		}
	}
	if count != 1 || !match {
		return errors.New("M5_FIELD_INVALID: status kind/payload mismatch")
	}
	return nil
}
func (v NetworkStatusItem) MarshalJSON() ([]byte, error) {
	if e := v.Validate(); e != nil {
		return nil, e
	}
	type wire NetworkStatusItem
	return json.Marshal(wire(v))
}
func (v *NetworkStatusItem) UnmarshalJSON(data []byte) error {
	type wire NetworkStatusItem
	var x wire
	if e := json.Unmarshal(data, &x); e != nil {
		return e
	}
	next := NetworkStatusItem(x)
	if e := next.Validate(); e != nil {
		return e
	}
	*v = next
	return nil
}
