package domain

import (
	"strings"
	"testing"
)

func TestNetworkStatusQueryRejectsCommandsAmbiguityAndUnsupportedViews(t *testing.T) {
	for _, q := range []NetworkStatusQuery{
		{Subsystem: "routing", View: "show running-config"},
		{Subsystem: "routing", View: "routes", Filter: "10.0.0.1/24"},
		{Subsystem: "routing", View: "routes", Filter: "::/0"},
		{Subsystem: "routing", View: "bgp-received"},
		{Subsystem: "routing", View: "bgp-received", Filter: "peer;show"},
		{Subsystem: "routing", View: "summary", Filter: "peer"},
		{Subsystem: "ha", View: "routes"},
		{Subsystem: "ipvs", View: "virtual-servers"},
		{Subsystem: "ha", Limit: -1},
		{Subsystem: "ha", Limit: 201},
		{Subsystem: "ha", Cursor: strings.Repeat("x", 1025)},
	} {
		if _, err := NormalizeNetworkStatusQuery(q); err != ErrNetworkStatusQuery {
			t.Fatalf("accepted %#v: %v", q, err)
		}
	}
	for _, q := range []NetworkStatusQuery{{Subsystem: "ha"}, {Subsystem: "wan"}, {Subsystem: "routing", View: "routes", Filter: "0.0.0.0/0"}, {Subsystem: "routing", View: "bgp-received", Filter: "peer-A"}} {
		normalized, err := NormalizeNetworkStatusQuery(q)
		if err != nil || normalized.Limit != 50 || normalized.View == "" {
			t.Fatal(normalized, err)
		}
	}
}

func TestUnprobedCapabilitiesNeverClaimRuntimeAvailability(t *testing.T) {
	for _, caps := range []NetworkServicesCapabilities{
		{Schema: 2},
		{Schema: 1, Supported: []string{"routing"}, Available: []string{"routing"}},
		{Schema: 1, ComponentVersions: map[string]string{"frr": "8.4.4"}},
		{Schema: 1, ProfileDigest: "unprobed"},
		{Schema: 1, ProductionReady: true},
		{Schema: 1, Probed: true, Supported: []string{"routing"}, Available: []string{"ha"}},
		{Schema: 1, Supported: []string{"routing", "routing"}},
		{Schema: 1, ConfigMutationTimeoutMS: 999999},
	} {
		if ValidateNetworkServicesCapabilities(caps) == nil {
			t.Fatal("ambiguous capabilities accepted", caps)
		}
	}
	if err := ValidateNetworkServicesCapabilities(NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}}); err != nil {
		t.Fatal(err)
	}
}
