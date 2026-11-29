package keepalived

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func fixture() domain.Config {
	c := config.Defaults()
	c.Zones = []domain.Zone{{ID: "lan"}}
	c.Interfaces = []domain.Interface{{ID: "lan0", SystemName: "eth1", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "lan", IPv4Addresses: []string{"10.10.0.1/24"}}}
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, HA: &domain.VRRPConfig{Enabled: true, Groups: []domain.VRRPGroup{{ID: "ha1", InterfaceID: "lan0", VRID: 42, Addresses: []string{"10.10.0.10/24"}, LocalAddress: "10.10.0.1", Peers: []string{"10.10.0.2"}}}}}
	return c
}

func TestRenderVRRPReadinessAndPreemption(t *testing.T) {
	c := fixture()
	b, err := Render(c, RenderBindings{Generation: 4})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"state BACKUP", "version 3", "virtual_router_id 42", "priority 100", "nopreempt", "10.10.0.10/24 dev eth1", "-generation 4 -dependencies ENGINE,M1", "weight 0", "init_fail"} {
		if !bytes.Contains(b, []byte(want)) {
			t.Fatalf("missing %q in %s", want, b)
		}
	}
	c.NetworkServices.HA.Groups[0].Preempt = true
	c.NetworkServices.HA.Groups[0].PreemptDelaySeconds = 20
	b, err = Render(c, RenderBindings{Generation: 4})
	if err != nil || !strings.Contains(string(b), "preempt_delay 20") || strings.Contains(string(b), "nopreempt") {
		t.Fatalf("preemption: %s %v", b, err)
	}
}

func TestRenderRejectsUnsafeInput(t *testing.T) {
	for _, mutate := range []func(*domain.Config){
		func(c *domain.Config) { c.Interfaces[0].SystemName = "eth1\nvirtual_routes" },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Peers[0] = "10.10.0.2\nscript evil" },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Addresses[0] = "10.10.0.1/24" },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Addresses[0] = "10.10.0.2/24" },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Peers = nil },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].TrackInterfaces = []string{"missing"} },
		func(c *domain.Config) { c.NetworkServices.HA.Groups[0].TrackSubsystems = []string{"API"} },
	} {
		c := fixture()
		mutate(&c)
		if _, err := Render(c, RenderBindings{Generation: 4}); err == nil {
			t.Fatal("accepted unsafe input")
		}
	}
	if _, err := Render(fixture(), RenderBindings{}); err == nil {
		t.Fatal("accepted zero generation")
	}
}

func syncFixture() domain.Config {
	c := fixture()
	c.Interfaces = append(c.Interfaces, domain.Interface{ID: "lan1", SystemName: "eth2", Mode: domain.InterfaceL3, AdminState: true, ZoneID: "lan", IPv4Addresses: []string{"10.11.0.1/24"}})
	c.NetworkServices.HA.Groups = append(c.NetworkServices.HA.Groups, domain.VRRPGroup{ID: "ha2", InterfaceID: "lan1", VRID: 43, Addresses: []string{"10.11.0.10/24"}, LocalAddress: "10.11.0.1", Peers: []string{"10.11.0.2"}})
	c.NetworkServices.HA.SyncGroups = []domain.VRRPSyncGroup{{ID: "pair", Members: []string{"ha1", "ha2"}}}
	return c
}

func TestRenderKeepsIdentityAcrossReorderAndDoesNotMutate(t *testing.T) {
	c := syncFixture()
	c.NetworkServices.HA.Groups[0].TrackSubsystems = []string{"ENGINE"}
	c.NetworkServices.HA.Groups[1].TrackSubsystems = []string{"ENGINE"}
	c.NetworkServices.HA.Groups[0].TrackInterfaces = []string{"lan1", "lan0"}
	before, _ := json.Marshal(c)
	first, e := Render(c, RenderBindings{Generation: 8})
	if e != nil {
		t.Fatal(e)
	}
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("renderer mutated intent")
	}
	slices.Reverse(c.NetworkServices.HA.Groups)
	slices.Reverse(c.NetworkServices.HA.SyncGroups[0].Members)
	slices.Reverse(c.NetworkServices.HA.Groups[1].TrackInterfaces)
	second, e := Render(c, RenderBindings{Generation: 8})
	if e != nil || !bytes.Equal(first, second) {
		t.Fatalf("reordered intent changed daemon identity: %v", e)
	}
	text := string(second)
	for _, want := range []string{"vrrp_instance ngfw_vrrp_ha1", "vrrp_instance ngfw_vrrp_ha2", "vrrp_sync_group ngfw_sync_pair", "check_unicast_src", "track_src_ip", "min_ttl 255 max_ttl 255", "  accept\n", "json_version 2", "vrrp_notify_fifo " + EventsPath} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(text, "ENGINE,ENGINE") {
		t.Fatal("duplicate helper dependency")
	}
	for _, forbidden := range []string{"static_ipaddress", "virtual_routes", "virtual_rules", "virtual_server", "use_vmac", "no_accept", "notify_master", "bfd_instance"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("foreign writer: %s", forbidden)
		}
	}
}

func TestRenderDisabledReleasesIntentWithoutHealthScript(t *testing.T) {
	for _, disable := range []func(*domain.Config){
		func(c *domain.Config) { c.NetworkServices.HA.Enabled = false },
		func(c *domain.Config) { c.NetworkServices.HA = nil },
		func(c *domain.Config) { c.NetworkServices.Enabled = false },
		func(c *domain.Config) { c.NetworkServices = nil },
	} {
		c := fixture()
		disable(&c)
		raw, e := Render(c, RenderBindings{Generation: 9})
		if e != nil || strings.Contains(string(raw), "vrrp_instance") || strings.Contains(string(raw), "script_user") {
			t.Fatalf("disabled intent: %s %v", raw, e)
		}
	}
}

func TestSyncMembersUseEquivalentDependenciesAndCoherentPriority(t *testing.T) {
	c := syncFixture()
	c.NetworkServices.HA.Groups[0].TrackSubsystems = []string{"ENGINE"}
	// [] and [ENGINE] both require the implicit ENGINE,M1 contract.
	c.NetworkServices.HA.Groups[0].Priority = 100
	if _, e := Render(c, RenderBindings{Generation: 4}); e != nil {
		t.Fatal(e)
	}
	c.NetworkServices.HA.Groups[1].Priority = 90
	if _, e := Render(c, RenderBindings{Generation: 4}); e == nil {
		t.Fatal("accepted conflicting sync priorities")
	}
}

func TestNewGenerationCannotReuseScriptSuccess(t *testing.T) {
	c := fixture()
	old, e := Render(c, RenderBindings{Generation: 7})
	if e != nil {
		t.Fatal(e)
	}
	next, e := Render(c, RenderBindings{Generation: 8})
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(old), "vrrp_script ngfw_ready_7_ha1") || !strings.Contains(string(next), "vrrp_script ngfw_ready_8_ha1") || strings.Contains(string(next), "ngfw_ready_7_ha1") {
		t.Fatal("readiness script state can cross generations")
	}
	if !strings.Contains(string(next), "vrrp_instance ngfw_vrrp_ha1") {
		t.Fatal("generation changed instance identity")
	}
}
