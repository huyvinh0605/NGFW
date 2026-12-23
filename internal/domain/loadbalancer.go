package domain

type HAProxyConfig struct {
	Enabled        bool             `json:"enabled"`
	MaxConnections uint32           `json:"max_connections"`
	TLSMinVersion  string           `json:"tls_min_version"`
	LogLevel       string           `json:"log_level"`
	Timeouts       LBTimeouts       `json:"timeouts"`
	Services       []HAProxyService `json:"services"`
	Backends       []HAProxyBackend `json:"backends"`
}
type LBTimeouts struct {
	ConnectMS uint32 `json:"connect_ms"`
	ClientMS  uint32 `json:"client_ms"`
	ServerMS  uint32 `json:"server_ms"`
	CheckMS   uint32 `json:"check_ms"`
}
type HAProxyService struct {
	ID                     string         `json:"id"`
	ListenAddress          string         `json:"listen_address"`
	Port                   uint16         `json:"port"`
	Mode                   string         `json:"mode"`
	TLSMode                string         `json:"tls_mode"`
	CertificateRef         string         `json:"certificate_ref,omitempty"`
	BackendID              string         `json:"backend_id"`
	Access                 ServiceAccess  `json:"access"`
	Rules                  []ServiceRoute `json:"rules"`
	RedirectHTTPSServiceID string         `json:"redirect_https_service_id,omitempty"`
	ClientTimeoutMS        uint32         `json:"client_timeout_ms,omitempty"`
	Log                    bool           `json:"log"`
}
type ServiceAccess struct {
	SourceZones    []string `json:"source_zones"`
	SourceCIDRs    []string `json:"source_cidrs"`
	InspectionMode string   `json:"inspection_mode"`
}
type ServiceRoute struct {
	Priority   uint16 `json:"priority"`
	Host       string `json:"host,omitempty"`
	SNI        string `json:"sni,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	BackendID  string `json:"backend_id"`
}
type HAProxyBackend struct {
	ID               string          `json:"id"`
	Mode             string          `json:"mode"`
	Algorithm        string          `json:"algorithm"`
	Servers          []HAProxyServer `json:"servers"`
	Health           LBHealthCheck   `json:"health"`
	TLS              BackendTLS      `json:"tls"`
	ConnectTimeoutMS uint32          `json:"connect_timeout_ms,omitempty"`
	ServerTimeoutMS  uint32          `json:"server_timeout_ms,omitempty"`
}
type HAProxyServer struct {
	ID             string `json:"id"`
	Address        string `json:"address"`
	Port           uint16 `json:"port"`
	Weight         uint16 `json:"weight"`
	MaxConnections uint32 `json:"max_connections"`
	ProxyProtocol  string `json:"proxy_protocol"`
}
type LBHealthCheck struct {
	Kind           string `json:"kind"`
	Port           uint16 `json:"port,omitempty"`
	URI            string `json:"uri,omitempty"`
	ExpectedStatus uint16 `json:"expected_status,omitempty"`
	IntervalMS     uint32 `json:"interval_ms"`
	Rise           uint8  `json:"rise"`
	Fall           uint8  `json:"fall"`
}
type BackendTLS struct {
	Enabled    bool   `json:"enabled"`
	CARef      string `json:"ca_ref,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}
