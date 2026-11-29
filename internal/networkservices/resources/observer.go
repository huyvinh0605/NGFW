package resources

import (
	"context"
	"encoding/json"
)

type Link struct {
	Index       int      `json:"ifindex"`
	Name        string   `json:"ifname"`
	Flags       []string `json:"flags"`
	MTU         int      `json:"mtu"`
	MAC         string   `json:"address"`
	ParentIndex int      `json:"link_index"`
	Parent      string   `json:"link"`
	MasterIndex int      `json:"-"`
	Master      string   `json:"-"`
	Kind        string   `json:"-"`
	VLANID      int      `json:"-"`
}

type Address struct {
	IfIndex int    `json:"ifindex"`
	Prefix  string `json:"prefix"` // Host bits are retained, unlike a route prefix.
}
type NextHop struct {
	Gateway string   `json:"gateway"`
	Device  string   `json:"dev"`
	Weight  uint16   `json:"weight"`
	Flags   []string `json:"flags,omitempty"`
}
type Route struct {
	Key         RouteKey
	Protocol    uint8
	NextHops    []NextHop
	Unsupported bool // Has route attributes outside the M1 static-route model.
	// BGPNextHopResolved permits read-only WAN observation of a verified
	// zebra nexthop object. It does not clear the M1 ownership fence.
	BGPNextHopResolved bool
}
type RoutingRule struct {
	Family          uint8
	Priority        uint32
	InputInterface  string
	OutputInterface string
	Native          json.RawMessage // Preserve selectors M5 does not interpret.
}
type KernelSnapshot struct {
	Links     []Link
	Routes    []Route
	Addresses []Address
	Rules     []RoutingRule
}
type KernelObserver interface {
	Observe(context.Context) (KernelSnapshot, error)
}
