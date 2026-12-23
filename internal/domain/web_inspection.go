package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// The absent selector is intentionally legacy. Unknown values never opt out of
// inspection by falling back to a backend that ignores the new fields.
type WebBackend string

const (
	WebBackendLegacy WebBackend = "LEGACY_SURICATA"
	WebBackendSquid  WebBackend = "SQUID_ICAP_MODSECURITY"
	WebDetectOnly               = "DETECT_ONLY"
	WebEnforce                  = "ENFORCE"
	WebHTTP1Only                = "HTTP1_ONLY"
)

func (b WebBackend) Valid() bool { return b == WebBackendLegacy || b == WebBackendSquid }

func EffectiveWebBackend(c Config) WebBackend {
	if c.RequestGate == nil || c.RequestGate.Backend == "" {
		return WebBackendLegacy
	}
	return c.RequestGate.Backend
}

func UsesWebInspection(c Config) bool {
	return UsesM4(c) && EffectiveWebBackend(c) == WebBackendSquid
}

// RequiresWebRuntime reports whether an enabled allow policy selects the configured WAF.
// An empty selector has no listener or process generation to publish.
func RequiresWebRuntime(c Config) bool {
	if !UsesWebInspection(c) {
		return false
	}
	profiles := make(map[string]bool)
	for _, profile := range c.Profiles {
		if profile.RequestGate != nil && profile.RequestGate.Enabled {
			profiles[profile.ID] = true
		}
	}
	for _, policy := range c.Policies {
		if policy.Enabled && policy.Action == "ALLOW" && profiles[policy.SecurityProfileID] {
			return true
		}
	}
	return false
}

// HasWebExtension includes dormant state. A legacy editor must not erase it.
func HasWebExtension(c Config) bool {
	if c.RequestGate != nil && (c.RequestGate.Backend != "" || c.RequestGate.WebInspection != nil) {
		return true
	}
	for _, p := range c.Profiles {
		if p.RequestGate != nil && p.RequestGate.WebProfileID != "" {
			return true
		}
	}
	return false
}

type WebInspectionConfig struct {
	SchemaVersion        uint16       `json:"schema_version"`
	BundleID             string       `json:"bundle_id"`
	ProtocolPolicy       string       `json:"protocol_policy"`
	RequireCompleteBody  bool         `json:"require_complete_body"`
	MaxActiveRequests    int          `json:"max_active_requests"`
	MaxPerClientRequests int          `json:"max_per_client_requests"`
	MaxPendingJobs       int          `json:"max_pending_jobs"`
	WorkerProcesses      int          `json:"worker_processes"`
	MaxRawBytesTotal     int64        `json:"max_raw_bytes_total"`
	MaxDecodedBytesTotal int64        `json:"max_decoded_bytes_total"`
	BodyReadTimeoutMS    int          `json:"body_read_timeout_ms"`
	NativeTimeoutMS      int          `json:"native_timeout_ms"`
	ReleaseTimeoutMS     int          `json:"release_timeout_ms"`
	DrainTimeoutMS       int          `json:"drain_timeout_ms"`
	Profiles             []WebProfile `json:"profiles"`
}

type WebProfile struct {
	ID                      string `json:"id"`
	Mode                    string `json:"mode"`
	ParanoiaLevel           int    `json:"paranoia_level"`
	InboundAnomalyThreshold int    `json:"inbound_anomaly_threshold"`
	ExclusionBundleID       string `json:"exclusion_bundle_id"`
}

func CloneWebConfig(c *WebInspectionConfig) *WebInspectionConfig {
	if c == nil {
		return nil
	}
	out := *c
	if c.Profiles != nil {
		out.Profiles = append([]WebProfile{}, c.Profiles...)
	}
	return &out
}

// Defaults are explicit for a newly-created web draft only. Loading an old
// RequestGateConfig never creates or enables a web extension.
func DefaultWebInspectionConfig() WebInspectionConfig {
	return WebInspectionConfig{
		SchemaVersion: 1, BundleID: "web-crs-4-25-2", ProtocolPolicy: WebHTTP1Only,
		RequireCompleteBody: true, MaxActiveRequests: 16, MaxPerClientRequests: 4,
		MaxPendingJobs: 16, WorkerProcesses: 2, MaxRawBytesTotal: 8 << 20,
		MaxDecodedBytesTotal: 8 << 20, BodyReadTimeoutMS: 10000,
		NativeTimeoutMS: 1000, ReleaseTimeoutMS: 1000, DrainTimeoutMS: 10000,
		Profiles: []WebProfile{{ID: "web-default", Mode: WebEnforce, ParanoiaLevel: 1,
			InboundAnomalyThreshold: 5, ExclusionBundleID: "none"}},
	}
}

type WebCapabilities struct {
	SchemaVersion uint16 `json:"schema_version"`
	HTTP1         bool   `json:"http1"`
	HTTP2         bool   `json:"http2"`
	InboundTLS    bool   `json:"inbound_tls"`
	IPv6          bool   `json:"ipv6"`
	PartialBody   bool   `json:"partial_body"`
	// RuntimeReady is separate from the format capabilities used by validation.
	Installed     bool   `json:"installed"`
	TLSConfigured bool   `json:"tls_configured"`
	RuntimeReady  bool   `json:"runtime_ready"`
	Reason        string `json:"reason,omitempty"`
}

// These are the bounded configuration contracts, not a live component probe.
// Only activation readback may publish RuntimeReady=true.
func WebSchemaCapabilities() WebCapabilities {
	return WebCapabilities{SchemaVersion: 1, HTTP1: true, Reason: "WEB_RUNTIME_NOT_ACTIVATED"}
}

type WebError string

func (e WebError) Error() string     { return string(e) }
func (e WebError) ErrorCode() string { return string(e) }

const (
	ErrWebUnsupported WebError = "WEB_BACKEND_UNSUPPORTED"
	ErrWebUnavailable WebError = "WEB_RUNTIME_UNAVAILABLE"
	ErrWebConflict    WebError = "WEB_CONFIG_CONFLICT"
)

type WebMutationCapabilities struct {
	SchemaVersion uint16 `json:"schema_version"`
	RuntimeEpoch  string `json:"runtime_epoch"`
	ConfigWrite   bool   `json:"config_write"`
	HasExtension  bool   `json:"has_extension"`
}

func WebProfileDigest(bundleID string, p WebProfile) string {
	data, _ := json.Marshal(struct {
		Version  int        `json:"version"`
		BundleID string     `json:"bundle_id"`
		Profile  WebProfile `json:"profile"`
	}{1, bundleID, p})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
