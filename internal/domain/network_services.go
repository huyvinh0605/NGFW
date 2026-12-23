package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"
)

const NetworkServicesSchema uint16 = 1

type NetworkServicesConfig struct {
	Schema       uint16              `json:"schema"`
	Enabled      bool                `json:"enabled"`
	Routing      *RoutingConfig      `json:"routing,omitempty"`
	WAN          *WANMultiLinkConfig `json:"wan,omitempty"`
	LoadBalancer *HAProxyConfig      `json:"load_balancer,omitempty"`
	HA           *VRRPConfig         `json:"ha,omitempty"`
}

func CloneNetworkServices(value *NetworkServicesConfig) *NetworkServicesConfig {
	if value == nil {
		return nil
	}
	clone := *value
	clone.Routing = CloneRoutingConfig(value.Routing)
	if value.WAN != nil {
		v := *value.WAN
		v.Paths = slices.Clone(v.Paths)
		v.Prefixes = slices.Clone(v.Prefixes)
		v.HealthChecks = slices.Clone(v.HealthChecks)
		clone.WAN = &v
	}
	if value.LoadBalancer != nil {
		v := *value.LoadBalancer
		v.Services = slices.Clone(v.Services)
		v.Backends = slices.Clone(v.Backends)
		for i := range v.Services {
			v.Services[i].Access.SourceZones = slices.Clone(v.Services[i].Access.SourceZones)
			v.Services[i].Access.SourceCIDRs = slices.Clone(v.Services[i].Access.SourceCIDRs)
			v.Services[i].Rules = slices.Clone(v.Services[i].Rules)
		}
		for i := range v.Backends {
			v.Backends[i].Servers = slices.Clone(v.Backends[i].Servers)
		}
		clone.LoadBalancer = &v
	}
	if value.HA != nil {
		v := *value.HA
		v.Groups = slices.Clone(v.Groups)
		v.SyncGroups = slices.Clone(v.SyncGroups)
		for i := range v.Groups {
			g := &v.Groups[i]
			g.Addresses = slices.Clone(g.Addresses)
			g.Peers = slices.Clone(g.Peers)
			g.TrackInterfaces = slices.Clone(g.TrackInterfaces)
			g.TrackSubsystems = slices.Clone(g.TrackSubsystems)
		}
		for i := range v.SyncGroups {
			v.SyncGroups[i].Members = slices.Clone(v.SyncGroups[i].Members)
		}
		clone.HA = &v
	}
	return &clone
}

// Strict decoding is local to this optional subtree. Legacy Config decoding
// retains its existing contract. Reject ambiguous duplicate keys before the
// standard decoder can silently keep the last value.
func (c *NetworkServicesConfig) UnmarshalJSON(raw []byte) error {
	if len(raw) > 2<<20 || !utf8.Valid(raw) {
		return fmt.Errorf("network_services: invalid or oversized JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := scanNetworkJSON(d, 0); err != nil {
		return fmt.Errorf("network_services: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("network_services: trailing JSON")
	}
	type wire NetworkServicesConfig
	var next wire
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&next); err != nil {
		return fmt.Errorf("network_services: %w", err)
	}
	if err := checkNetworkJSONFields(raw, reflect.TypeOf(next), "network_services"); err != nil {
		return err
	}
	*c = NetworkServicesConfig(next)
	return nil
}

func scanNetworkJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("JSON nesting limit exceeded")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		keys := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid object key")
			}
			if keys[name] {
				return fmt.Errorf("duplicate key %q", name)
			}
			keys[name] = true
			if err := scanNetworkJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := scanNetworkJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter")
	}
	_, err = d.Token()
	return err
}

func checkNetworkJSONFields(raw json.RawMessage, t reflect.Type, path string) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if t.Kind() != reflect.Pointer && t.Kind() != reflect.Slice && t.Kind() != reflect.Map {
			return fmt.Errorf("%s: null is not allowed", path)
		}
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return err
		}
		allowed := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				allowed[name] = f.Type
			}
		}
		for name, value := range fields {
			ft, ok := allowed[name]
			if !ok {
				return fmt.Errorf("%s.%s: unknown field", path, name)
			}
			if err := checkNetworkJSONFields(value, ft, path+"."+name); err != nil {
				return err
			}
		}
	case reflect.Slice:
		var values []json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil {
			return err
		}
		for i, value := range values {
			if err := checkNetworkJSONFields(value, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func UsesNetworkServices(c Config) bool { return c.NetworkServices != nil && c.NetworkServices.Enabled }
