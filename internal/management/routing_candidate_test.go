package management

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestRoutingCandidateRequiresPairedEngineAndSurvivesValidation(t *testing.T) {
	value := config.Defaults()
	value.Zones = []domain.Zone{{ID: "wan"}, {ID: "lan"}, {ID: "mgmt"}}
	value.Interfaces = []domain.Interface{
		{ID: "wan0", SystemName: "eth0", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "wan", IPv4Addresses: []string{"192.0.2.2/24"}},
		{ID: "lan0", SystemName: "eth1", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "lan", IPv4Addresses: []string{"10.10.0.1/24"}},
		{ID: "mgmt0", SystemName: "eth2", Mode: domain.InterfaceManagement, AdminState: true, ZoneID: "mgmt", IPv4Addresses: []string{"192.168.100.1/24"}},
	}
	passive := false
	value.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{
		Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"},
		OSPF: &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "wan0", Area: "0.0.0.0", Passive: &passive}}},
	}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, paired := range []bool{false, true} {
		t.Run(map[bool]string{false: "cache-only", true: "paired"}[paired], func(t *testing.T) {
			base := &runtimeAPIFake{}
			a := newRuntimeAPIForTest(t, base)
			a.Token = "token"
			caps := domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}}
			if paired {
				caps.ConfigMutationTimeoutMS = domain.NetworkConfigMutationTimeoutMS
			}
			a.Runtime = &pairedAPIRuntime{runtimeAPIFake: base, caps: caps}
			call := func(method, path string, body []byte) *deadlineWriter {
				r := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewReader(body))
				r.Header.Set("Authorization", "Bearer token")
				w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
				a.Handler().ServeHTTP(w, r)
				return w
			}
			w := call("PUT", "config/candidate", raw)
			if !paired {
				if w.Code != 400 || a.Config.Candidate().NetworkServices != nil || base.commitCalls != 0 {
					t.Fatal("read-only support allowed routing mutation", w.Code, w.Body.String())
				}
				return
			}
			if w.Code != 200 {
				t.Fatal("paired routing candidate rejected", w.Code, w.Body.String())
			}
			for _, path := range []string{"policies/validate", "policies/commit"} {
				w = call("POST", path, []byte(`{"expected_version":0}`))
				if w.Code != 200 {
					t.Fatal(path, w.Code, w.Body.String())
				}
			}
			if base.commitCalls != 1 || base.lastCommitted.NetworkServices == nil || !base.lastCommitted.NetworkServices.Routing.Enabled {
				t.Fatal("routing intent lost before engine delegation")
			}
		})
	}
}
