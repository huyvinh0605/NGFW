package resources

type ResourceOwner string

const (
	SentinelManaged       ResourceOwner = "SENTINEL_MANAGED"
	ExternalDaemonManaged ResourceOwner = "EXTERNAL_DAEMON_MANAGED"
	KernelRuntime         ResourceOwner = "KERNEL_RUNTIME"
	ObservedOnly          ResourceOwner = "OBSERVED_ONLY"
)

// FRR 8.4 owns 196 (RTPROT_ZSTATIC) and treats it as self-originated.
// Reserve 200 only after host collision checks; the exact ownership manifest
// remains mandatory. A protocol number alone never proves ownership.
const StaticRouteProtocol uint8 = 200

type RouteKey struct {
	Family  uint8  `json:"family"`
	Table   uint32 `json:"table"`
	Metric  uint32 `json:"metric"`
	Prefix  string `json:"prefix"`
	Gateway string `json:"gateway"`
	IfIndex int    `json:"ifindex"`
	Type    uint8  `json:"type"`
}
type RouteClaim struct {
	Key        RouteKey      `json:"key"`
	RouteID    string        `json:"route_id"`
	Owner      ResourceOwner `json:"owner"`
	Protocol   uint8         `json:"protocol"`
	Generation uint64        `json:"generation"`
}
