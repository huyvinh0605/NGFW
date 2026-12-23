package config

import (
	"fmt"
	"net/netip"

	"github.com/kltngfw/ngfw/internal/domain"
)

// MaxAdmissionRules is a schema bound, not a claim about dataplane capacity.
const MaxAdmissionRules = 128

func ValidateProtection(c domain.Config) []string {
	var errs []string
	for _, p := range c.Profiles {
		if p.FlowML != nil && p.FlowML.Mode != "OFF" {
			errs = append(errs, "profile "+p.ID+" flow_ml.mode: ML implementation is deferred; only OFF is supported")
		}
	}
	p := c.Protection
	if p == nil {
		return errs
	}
	if p.SchemaVersion != 1 {
		errs = append(errs, "protection.schema_version: must be 1")
	}
	if p.FlowML != nil && p.FlowML.Enabled {
		errs = append(errs, "protection.flow_ml.enabled: ML implementation is deferred")
	}
	a := p.Admission
	if a == nil {
		return errs
	}
	if a.Mode != "OFF" && a.Mode != "OBSERVE" && a.Mode != "ENFORCE" {
		errs = append(errs, "protection.admission.mode: expected OFF, OBSERVE or ENFORCE")
	}
	if len(a.Rules) > MaxAdmissionRules {
		errs = append(errs, "protection.admission.rules: exceeds schema limit")
	}
	if a.Mode != "OFF" && len(a.Rules) == 0 {
		errs = append(errs, "protection.admission.rules: required when enabled")
	}
	zones := make(map[string]domain.Zone, len(c.Zones))
	protectedZones := map[string]bool{}
	for _, iface := range c.Interfaces {
		if iface.Mode == domain.InterfaceManagement || iface.SystemName == "lo" {
			protectedZones[iface.ZoneID] = true
		}
	}
	for _, z := range c.Zones {
		zones[z.ID] = z
	}
	ids := map[string]bool{}
	for i, r := range a.Rules {
		path := fmt.Sprintf("protection.admission.rules[%d]", i)
		add := func(s string) { errs = append(errs, path+": "+s) }
		if err := domain.ValidateIdentifier(r.ID); err != nil {
			add("id: " + err.Error())
		}
		if ids[r.ID] {
			add("duplicate id")
		}
		ids[r.ID] = true
		if r.Target != "NGFW" && r.Target != "INSPECTION" && r.Target != "DESTINATION" {
			add("invalid target")
		}
		if err := domain.ValidateIdentifier(r.Scope.ID); err != nil {
			add("scope.id: " + err.Error())
		}
		if r.Scope.Direction != "ORIGINAL" && r.Scope.Direction != "REPLY" && r.Scope.Direction != "BOTH" {
			add("invalid scope.direction")
		}
		if len(r.Scope.ZoneIDs) == 0 || len(r.Scope.ZoneIDs) > 32 {
			add("scope.zone_ids: require 1..32 explicit zones")
		}
		seen := map[string]bool{}
		for _, id := range r.Scope.ZoneIDs {
			if protectedZones[id] {
				add("management/loopback zone is outside admission scope: " + id)
			}
			if _, ok := zones[id]; !ok {
				add("unknown scope zone " + id)
			}
			if seen[id] {
				add("duplicate scope zone " + id)
			}
			seen[id] = true
		}
		if len(r.Scope.DestinationCIDRs) > 128 || len(r.Scope.Services) > 128 {
			add("scope list exceeds schema limit")
		}
		for _, raw := range r.Scope.DestinationCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
				add("destination_cidrs: canonical IPv4 prefix required")
			}
		}
		if _, err := domain.CanonicalServiceList(r.Scope.Services); err != nil {
			add("services: " + err.Error())
		}
		switch r.Metric {
		case "PACKETS_PER_SECOND", "BYTES_PER_SECOND", "NEW_CONNECTIONS_PER_SECOND":
			if r.Metric == "NEW_CONNECTIONS_PER_SECOND" {
				add("NEW_CONNECTIONS_PER_SECOND: unique connection rate is unsupported; packet NEW/SYN rates are not substitutes")
			}
			if r.Rate == 0 || r.Burst == 0 || r.ConcurrentMax != 0 {
				add("rate metrics require positive rate/burst and no concurrent_max")
			}
		case "CONCURRENT_CONNECTIONS":
			if r.ConcurrentMax == 0 || r.Rate != 0 || r.Burst != 0 {
				add("concurrent metric requires positive concurrent_max and no rate/burst")
			}
		default:
			add("invalid metric")
		}
		if r.Metric == "BYTES_PER_SECOND" {
			if r.ByteLayer != "L3" {
				add("byte_layer: only explicit L3 is described by this schema")
			}
		} else if r.ByteLayer != "" {
			add("byte_layer is only valid for byte metrics")
		}
		if err := domain.ValidateIdentifier(r.AlgorithmID); err != nil {
			add("algorithm_id: " + err.Error())
		}
		if r.AlgorithmID == domain.AdmissionConnectionAlgorithm {
			if r.Metric != "CONCURRENT_CONNECTIONS" {
				add("stock connlimit requires CONCURRENT_CONNECTIONS")
			}
			if r.OnResourceFailure != "KERNEL_NATIVE" && !((a.Mode == "OBSERVE" || a.Mode == "OFF") && r.OnResourceFailure == "CONTINUE_LEGACY") {
				add("stock connlimit ENFORCE requires KERNEL_NATIVE; allocator fail-open is unsupported")
			}
		} else if r.OnResourceFailure != "CONTINUE_LEGACY" && r.OnResourceFailure != "DROP_SCOPE" {
			add("on_resource_failure: expected CONTINUE_LEGACY or DROP_SCOPE for this algorithm")
		}
	}
	return errs
}
