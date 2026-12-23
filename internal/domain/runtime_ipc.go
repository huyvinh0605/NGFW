package domain

import "time"

const RuntimeIPCProtocolVersion uint16 = 3

type SessionQuery struct {
	View            string         `json:"view,omitempty"`
	GroupID         string         `json:"group_id,omitempty"`
	SourceIP        string         `json:"source_ip,omitempty"`
	DestinationIP   string         `json:"destination_ip,omitempty"`
	Protocol        uint8          `json:"protocol,omitempty"`
	SourceZone      string         `json:"source_zone,omitempty"`
	DestinationZone string         `json:"destination_zone,omitempty"`
	State           SessionState   `json:"state,omitempty"`
	Decision        Decision       `json:"decision,omitempty"`
	TupleView       string         `json:"tuple_view,omitempty"`
	ConnectionType  ConnectionType `json:"connection_type,omitempty"`
	Page            int            `json:"page,omitempty"`
	PageSize        int            `json:"page_size,omitempty"`
}

// SessionGroup contains only rollups. The corresponding Items entry is still
// an individual, unmodified session and can be looked up by its real ID.
type SessionGroup struct {
	ID          string               `json:"id"`
	Count       int                  `json:"count"`
	SourcePorts int                  `json:"source_ports"`
	States      map[SessionState]int `json:"states"`
	Bytes       uint64               `json:"bytes"`
	Packets     uint64               `json:"packets"`
	Incomplete  bool                 `json:"incomplete"`
	FirstSeen   time.Time            `json:"first_seen"`
	LastSeen    time.Time            `json:"last_seen"`
}

type SessionPage struct {
	View          string                  `json:"view,omitempty"`
	GroupTotal    int                     `json:"group_total,omitempty"`
	Groups        map[string]SessionGroup `json:"groups,omitempty"`
	Counts        *SessionCounts          `json:"counts,omitempty"`
	Generation    uint64                  `json:"generation,omitempty"`
	Items         []RuntimeSession        `json:"items"`
	Page          int                     `json:"page"`
	PageSize      int                     `json:"page_size"`
	Total         int                     `json:"total"`
	HasMore       bool                    `json:"has_more"`
	StoreRevision uint64                  `json:"store_revision"`
	SnapshotTime  time.Time               `json:"snapshot_time"`
}

type DashboardCounters struct {
	Active     uint64    `json:"active_connections"`
	Allowed    uint64    `json:"allowed_connections"`
	M3Blocked  uint64    `json:"m3_blocked_events"`
	WAFBlocked uint64    `json:"waf_blocked_requests"`
	SampledAt  time.Time `json:"sampled_at"`
	Scope      string    `json:"scope"`
}
type RuntimeStats struct {
	Dashboard           *DashboardCounters `json:"dashboard,omitempty"`
	M2                  *M2Stats           `json:"m2,omitempty"`
	ActiveSessions      uint64             `json:"active_sessions"`
	Created             uint64             `json:"created"`
	Closed              uint64             `json:"closed"`
	Invalidated         uint64             `json:"invalidated"`
	TrackingDrops       uint64             `json:"tracking_drops"`
	CapacityDrops       uint64             `json:"capacity_drops"`
	EventDrops          uint64             `json:"event_drops"`
	Resyncs             uint64             `json:"resyncs"`
	DumpIncomplete      uint64             `json:"dump_incomplete"`
	LastDumpBytes       uint64             `json:"last_dump_bytes"`
	LastDumpMillis      uint64             `json:"last_dump_millis"`
	GetChecks           uint64             `json:"get_checks"`
	GetUnavailable      uint64             `json:"get_unavailable"`
	ExpiryBacklog       uint64             `json:"expiry_backlog"`
	ExpiryOldestSeconds uint64             `json:"expiry_oldest_seconds"`
}

type M2Stats struct {
	Conntrack      M2ConntrackStats `json:"conntrack"`
	Ingest         M2IngestStats    `json:"ingest"`
	Resync         M2ResyncStats    `json:"resync"`
	Store          M2StoreStats     `json:"store"`
	CounterRefresh M2CounterStats   `json:"counter_refresh"`
}

type M2ConntrackStats struct {
	Count        *uint64    `json:"count,omitempty"`
	Max          *uint64    `json:"max,omitempty"`
	InsertFailed *uint64    `json:"insert_failed,omitempty"`
	Drop         *uint64    `json:"drop,omitempty"`
	EarlyDrop    *uint64    `json:"early_drop,omitempty"`
	SampledAt    *time.Time `json:"sampled_at,omitempty"`
	Status       string     `json:"status"`
}

type M2IngestStats struct {
	NetlinkLoss     uint64 `json:"netlink_loss"`
	QueueRejected   uint64 `json:"queue_rejected"`
	RingOverwritten uint64 `json:"ring_overwritten"`
	QueueDepth      int    `json:"queue_depth"`
	QueueHighWater  uint64 `json:"queue_high_water"`
}

type M2ResyncStats struct {
	Failure       string     `json:"failure,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	LastComplete  *time.Time `json:"last_complete,omitempty"`
	Records       int        `json:"records"`
	Bytes         uint64     `json:"bytes"`
	DurationMs    uint64     `json:"duration_ms"`
	Reason        string     `json:"reason,omitempty"`
	Status        string     `json:"status"`
	Pending       int        `json:"pending"`
	OldestSeconds int64      `json:"oldest_seconds"`
}

type M2StoreStats struct {
	Active   uint64 `json:"active"`
	Capacity int    `json:"capacity"`
	Rejected uint64 `json:"rejected"`
}

type M2CounterStats struct {
	Pending   int    `json:"pending"`
	Merged    uint64 `json:"merged"`
	Completed uint64 `json:"completed"`
	Timeout   uint64 `json:"timeout"`
	Skipped   uint64 `json:"skipped"`
}

type RuntimeHealth struct {
	Status     string    `json:"status"`
	Message    string    `json:"message,omitempty"`
	Generation uint64    `json:"generation"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type RuntimeEventPage struct {
	Items        []RuntimeEvent `json:"items"`
	StreamID     string         `json:"stream_id"`
	GapFrom      uint64         `json:"gap_from,omitempty"`
	NextSequence uint64         `json:"next_sequence"`
}
