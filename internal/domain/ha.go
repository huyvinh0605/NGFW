package domain

import (
	"slices"
	"sort"
)

type VRRPConfig struct {
	Enabled    bool            `json:"enabled"`
	Groups     []VRRPGroup     `json:"groups"`
	SyncGroups []VRRPSyncGroup `json:"sync_groups"`
}
type VRRPGroup struct {
	ID                  string   `json:"id"`
	InterfaceID         string   `json:"interface_id"`
	VRID                uint8    `json:"vrid"`
	Addresses           []string `json:"addresses"`
	LocalAddress        string   `json:"local_address"`
	Peers               []string `json:"peers"`
	Priority            uint8    `json:"priority"`
	Preempt             bool     `json:"preempt"`
	PreemptDelaySeconds uint16   `json:"preempt_delay_seconds"`
	AdvertSeconds       uint8    `json:"advert_seconds"`
	TrackInterfaces     []string `json:"track_interfaces"`
	TrackSubsystems     []string `json:"track_subsystems"`
}
type VRRPSyncGroup struct {
	ID      string   `json:"id"`
	Members []string `json:"members"`
}

// VRRPDependencies is the same normalized contract for validation, rendering
// and helper evaluation. ENGINE and the verified M1 dataplane are mandatory.
func VRRPDependencies(g VRRPGroup) []string {
	deps := append([]string{"ENGINE", "M1"}, g.TrackSubsystems...)
	sort.Strings(deps)
	return slices.Compact(deps)
}
