package domain

type WANMultiLinkConfig struct {
	Enabled      bool             `json:"enabled"`
	Mode         string           `json:"mode"`
	Paths        []WANPath        `json:"paths"`
	Prefixes     []string         `json:"prefixes"`
	HealthChecks []WANHealthCheck `json:"health_checks"`
}
type WANPath struct {
	ID          string `json:"id"`
	InterfaceID string `json:"interface_id"`
	NeighborID  string `json:"neighbor_id"`
}
type WANHealthCheck struct {
	PathID     string `json:"path_id"`
	Address    string `json:"address"`
	Port       uint16 `json:"port"`
	IntervalMS uint32 `json:"interval_ms"`
	TimeoutMS  uint32 `json:"timeout_ms"`
	Rise       uint8  `json:"rise"`
	Fall       uint8  `json:"fall"`
}
