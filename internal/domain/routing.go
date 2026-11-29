package domain

import "slices"

// RoutingConfig describes the optional M5 IPv4 routing intent.
// Stored zero values remain unchanged; effective defaults belong to planning.
type RoutingConfig struct {
	Enabled           bool        `json:"enabled"`
	RouterID          string      `json:"router_id"`
	ZoneID            string      `json:"zone_id"`
	ReachablePrefixes []string    `json:"reachable_prefixes"`
	OSPF              *OSPFConfig `json:"ospf,omitempty"`
	BGP               *BGPConfig  `json:"bgp,omitempty"`
	BFD               BFDConfig   `json:"bfd"`
	Policy            RoutePolicy `json:"policy"`
}

type OSPFConfig struct {
	Enabled          bool             `json:"enabled"`
	Interfaces       []OSPFInterface  `json:"interfaces"`
	MaxPaths         uint8            `json:"max_paths"`
	DefaultOriginate bool             `json:"default_originate"`
	DefaultRouteMap  string           `json:"default_route_map,omitempty"`
	Redistribute     []Redistribution `json:"redistribute"`
}

type OSPFInterface struct {
	InterfaceID   string `json:"interface_id"`
	Area          string `json:"area"`
	Passive       *bool  `json:"passive,omitempty"`
	NetworkType   string `json:"network_type"`
	Cost          uint16 `json:"cost"`
	HelloSeconds  uint16 `json:"hello_seconds"`
	DeadSeconds   uint16 `json:"dead_seconds"`
	AuthSecretRef string `json:"auth_secret_ref,omitempty"`
	AuthKeyID     uint8  `json:"auth_key_id,omitempty"`
	BFDProfileID  string `json:"bfd_profile_id,omitempty"`
}

type BGPConfig struct {
	Enabled      bool             `json:"enabled"`
	LocalASN     uint32           `json:"local_asn"`
	Neighbors    []BGPNeighbor    `json:"neighbors"`
	Networks     []string         `json:"networks"`
	MaxPaths     uint8            `json:"max_paths"`
	Redistribute []Redistribution `json:"redistribute"`
}

type BGPNeighbor struct {
	ID            string           `json:"id"`
	Address       string           `json:"address"`
	RemoteASN     uint32           `json:"remote_asn"`
	InterfaceID   string           `json:"interface_id"`
	UpdateSource  string           `json:"update_source"`
	Shutdown      bool             `json:"shutdown"`
	AuthSecretRef string           `json:"auth_secret_ref,omitempty"`
	BFDProfileID  string           `json:"bfd_profile_id,omitempty"`
	AF            BGPAddressFamily `json:"address_family"`
}

type BGPAddressFamily struct {
	Family               string `json:"family"`
	ImportRouteMap       string `json:"import_route_map"`
	ExportRouteMap       string `json:"export_route_map"`
	MaximumPrefixes      uint32 `json:"maximum_prefixes"`
	DefaultOriginate     bool   `json:"default_originate"`
	DefaultRouteMap      string `json:"default_route_map,omitempty"`
	RetainReceivedRoutes bool   `json:"retain_received_routes"`
}

type Redistribution struct {
	Source     string `json:"source"`
	RouteMapID string `json:"route_map_id"`
}

type BFDConfig struct {
	Enabled  bool         `json:"enabled"`
	Profiles []BFDProfile `json:"profiles"`
	Peers    []BFDPeer    `json:"peers"`
}

type BFDProfile struct {
	ID         string `json:"id"`
	TransmitMS uint32 `json:"transmit_ms"`
	ReceiveMS  uint32 `json:"receive_ms"`
	Multiplier uint8  `json:"multiplier"`
}

type BFDPeer struct {
	ID           string `json:"id"`
	Address      string `json:"address"`
	LocalAddress string `json:"local_address"`
	InterfaceID  string `json:"interface_id"`
	ProfileID    string `json:"profile_id"`
}

// CloneRoutingConfig preserves nil/empty slices and optional zero values so
// cloning cannot silently change serialized Candidate/Running checksums.
func CloneRoutingConfig(value *RoutingConfig) *RoutingConfig {
	if value == nil {
		return nil
	}
	clone := *value
	clone.ReachablePrefixes = slices.Clone(value.ReachablePrefixes)
	if value.OSPF != nil {
		ospf := *value.OSPF
		ospf.Interfaces = slices.Clone(value.OSPF.Interfaces)
		for i := range ospf.Interfaces {
			ospf.Interfaces[i].Passive = cloneRoutingPointer(value.OSPF.Interfaces[i].Passive)
		}
		ospf.Redistribute = slices.Clone(value.OSPF.Redistribute)
		clone.OSPF = &ospf
	}
	if value.BGP != nil {
		bgp := *value.BGP
		bgp.Neighbors = slices.Clone(value.BGP.Neighbors)
		bgp.Networks = slices.Clone(value.BGP.Networks)
		bgp.Redistribute = slices.Clone(value.BGP.Redistribute)
		clone.BGP = &bgp
	}
	clone.BFD.Profiles = slices.Clone(value.BFD.Profiles)
	clone.BFD.Peers = slices.Clone(value.BFD.Peers)
	clone.Policy = cloneRoutePolicy(value.Policy)
	return &clone
}

func cloneRoutingPointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}
