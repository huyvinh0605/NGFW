package dataplane

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// Enabling alert-only flow ML must validate and must not change one nftables rule.
func TestFlowMLDoesNotChangeTheDataplane(t *testing.T) {
	for _, path := range []string{"../../configs/examples/enel-vmware.json", "../../configs/examples/m3-ids-lab.json"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var wrapped struct {
			Config json.RawMessage `json:"config"`
		}
		if json.Unmarshal(data, &wrapped) == nil && len(wrapped.Config) > 0 {
			data = wrapped.Config
		}
		var off domain.Config
		if err := json.Unmarshal(data, &off); err != nil {
			t.Fatal(err)
		}
		on := off
		on.Protection = &domain.ProtectionConfig{SchemaVersion: 1, FlowML: &domain.FlowMLRuntimeConfig{Enabled: true}}
		if errs := (config.Validator{}).Validate(on); len(errs) != 0 {
			t.Fatalf("%s: %v", path, errs)
		}
		if _, err := connectivity.CompileForCapabilities(on, 1, connectivity.Capabilities{Inspection: true, RequestGate: true}); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		options := M2CompileOptions{}
		_, _, before, err := prepareActivation(off, 1, options, false, ActivationSnapshotSchema)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		snapshot, _, after, err := prepareActivation(on, 1, options, false, ActivationSnapshotSchema)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: flow ML changed the ruleset", path)
		}
		if _, err := CompileActivationSnapshot(snapshot); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		on.Profiles = append([]domain.SecurityProfile{{ID: "x", FlowML: &domain.FlowMLProfile{Mode: "ENFORCE"}}}, on.Profiles...)
		if len(config.ValidateProtection(on)) == 0 {
			t.Fatal("per-profile ENFORCE accepted")
		}
	}
}
