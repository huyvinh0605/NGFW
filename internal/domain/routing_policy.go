package domain

import "slices"

// Routing policy is separate from SecurityPolicy. These are typed intent,
// never arbitrary route-map or command fragments for a privileged CLI.
type RoutePolicy struct {
	PrefixLists []PrefixList `json:"prefix_lists"`
	RouteMaps   []RouteMap   `json:"route_maps"`
}

type PrefixList struct {
	ID      string            `json:"id"`
	Entries []PrefixListEntry `json:"entries"`
}

type PrefixListEntry struct {
	Sequence  uint32 `json:"sequence"`
	Action    string `json:"action"`
	Prefix    string `json:"prefix"`
	MinLength *uint8 `json:"min_length,omitempty"`
	MaxLength *uint8 `json:"max_length,omitempty"`
}

type RouteMap struct {
	ID      string          `json:"id"`
	Entries []RouteMapEntry `json:"entries"`
}

type RouteMapEntry struct {
	Sequence        uint32  `json:"sequence"`
	Action          string  `json:"action"`
	PrefixListID    string  `json:"prefix_list_id,omitempty"`
	LocalPreference *uint32 `json:"local_preference,omitempty"`
	MED             *uint32 `json:"med,omitempty"`
	PrependLocalAS  uint8   `json:"prepend_local_as,omitempty"`
}

func cloneRoutePolicy(value RoutePolicy) RoutePolicy {
	clone := value
	clone.PrefixLists = slices.Clone(value.PrefixLists)
	for i := range clone.PrefixLists {
		clone.PrefixLists[i].Entries = slices.Clone(value.PrefixLists[i].Entries)
		for j := range clone.PrefixLists[i].Entries {
			entry := &clone.PrefixLists[i].Entries[j]
			entry.MinLength = cloneRoutingPointer(entry.MinLength)
			entry.MaxLength = cloneRoutingPointer(entry.MaxLength)
		}
	}
	clone.RouteMaps = slices.Clone(value.RouteMaps)
	for i := range clone.RouteMaps {
		clone.RouteMaps[i].Entries = slices.Clone(value.RouteMaps[i].Entries)
		for j := range clone.RouteMaps[i].Entries {
			entry := &clone.RouteMaps[i].Entries[j]
			entry.LocalPreference = cloneRoutingPointer(entry.LocalPreference)
			entry.MED = cloneRoutingPointer(entry.MED)
		}
	}
	return clone
}
