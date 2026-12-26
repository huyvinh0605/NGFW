package domain

// Stock connlimit counts newly evaluated flows, not all live conntrack entries.
// Keep this identifier shared with configuration validation, without importing
// the dataplane into the domain/config packages.
const AdmissionConnectionAlgorithm = "nft-connlimit-new-flow-v1"

// Protection is an opt-in extension. Nil preserves the legacy configuration
// encoding and never enables either admission or flow ML.
type ProtectionConfig struct {
	SchemaVersion uint16               `json:"schema_version"`
	Admission     *AdmissionConfig     `json:"admission,omitempty"`
	FlowML        *FlowMLRuntimeConfig `json:"flow_ml,omitempty"`
}

type AdmissionConfig struct {
	Mode  string          `json:"mode"`
	Rules []AdmissionRule `json:"rules"`
}

type AdmissionRule struct {
	ID                string         `json:"id"`
	Target            string         `json:"target"`
	Scope             AdmissionScope `json:"scope"`
	Metric            string         `json:"metric"`
	Rate              uint64         `json:"rate,string,omitempty"`
	Burst             uint64         `json:"burst,string,omitempty"`
	ConcurrentMax     uint64         `json:"concurrent_max,string,omitempty"`
	ByteLayer         string         `json:"byte_layer,omitempty"`
	AlgorithmID       string         `json:"algorithm_id"`
	OnResourceFailure string         `json:"on_resource_failure"`
}

type AdmissionScope struct {
	ID               string   `json:"id"`
	ZoneIDs          []string `json:"zone_ids"`
	DestinationCIDRs []string `json:"destination_cidrs,omitempty"`
	Services         []string `json:"services,omitempty"`
	Direction        string   `json:"direction"`
}

// FlowMLRuntimeConfig turns on ingestion of flow classifier alerts. It is alert
// only: it selects no dataplane state and cannot produce an enforcement intent.
// FlowMLProfile still reserves a name; per-profile modes other than OFF are rejected.
type FlowMLRuntimeConfig struct {
	Enabled bool `json:"enabled"`
}

type FlowMLProfile struct {
	Mode string `json:"mode"`
}

func CloneProtectionConfig(in *ProtectionConfig) *ProtectionConfig {
	if in == nil {
		return nil
	}
	out := *in
	if in.Admission != nil {
		a := *in.Admission
		a.Rules = append([]AdmissionRule(nil), in.Admission.Rules...)
		for i := range a.Rules {
			a.Rules[i].Scope.ZoneIDs = append([]string(nil), in.Admission.Rules[i].Scope.ZoneIDs...)
			a.Rules[i].Scope.DestinationCIDRs = append([]string(nil), in.Admission.Rules[i].Scope.DestinationCIDRs...)
			a.Rules[i].Scope.Services = append([]string(nil), in.Admission.Rules[i].Scope.Services...)
		}
		out.Admission = &a
	}
	if in.FlowML != nil {
		v := *in.FlowML
		out.FlowML = &v
	}
	return &out
}

func CloneFlowMLProfile(in *FlowMLProfile) *FlowMLProfile {
	if in == nil {
		return nil
	}
	out := *in
	return &out
}

// FlowMLEnabled reports the alert-only flow classifier switch.
func FlowMLEnabled(c Config) bool {
	return c.Protection != nil && c.Protection.FlowML != nil && c.Protection.FlowML.Enabled
}

// UsesProtection reports whether the configuration needs a protection backend in
// the dataplane. Alert-only flow ML does not, so it is not counted here.
func UsesProtection(c Config) bool {
	if c.Protection != nil {
		if a := c.Protection.Admission; a != nil && a.Mode != "OFF" {
			return true
		}
	}
	for _, p := range c.Profiles {
		if p.FlowML != nil && p.FlowML.Mode != "OFF" {
			return true
		}
	}
	return false
}

func HasProtectionExtension(c Config) bool {
	if c.Protection != nil {
		return true
	}
	for _, p := range c.Profiles {
		if p.FlowML != nil {
			return true
		}
	}
	return false
}
