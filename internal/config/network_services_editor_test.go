package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

// The web interaction tests use this same whole-Candidate fixture. Check it
// against strict Go decoding and real pure validators, rather than validating
// one frontend fixture against a second frontend schema alone.
func TestNetworkServicesEditorWireFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "m5-editor.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c domain.Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if issues := (Validator{}).Validate(c); len(issues) != 0 {
		t.Fatal(issues)
	}
	if c.NetworkServices == nil || c.NetworkServices.Enabled || c.NetworkServices.LoadBalancer.Services[0].Rules != nil || c.NetworkServices.Routing.OSPF.Interfaces[1].Passive != nil || c.NetworkServices.Routing.Policy.RouteMaps[0].Entries[0].MED == nil {
		t.Fatal("fixture lost disabled state, nil, or explicit zero")
	}
}
