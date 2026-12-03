package dataplane

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func readM3SnapshotFixture(t *testing.T, name string) ActivationSnapshot {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ActivationSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestM3AcceptsSnapshotBytesFromPreviousCompiler(t *testing.T) {
	for _, fixture := range []string{"activation-schema1-m3", "activation-schema3-ids", "activation-schema3-ips",
		"activation-schema3-off", "activation-schema3-m4", "activation-schema3-m5"} {
		t.Run(fixture, func(t *testing.T) {
			old := readM3SnapshotFixture(t, fixture)
			if _, err := CompileActivationSnapshot(old); err != nil {
				t.Fatal(err)
			}
			recovered, err := upgradeActivationSnapshot(old)
			if err != nil || recovered.Schema != 3 || recovered.Generation != old.Generation {
				t.Fatalf("recovery used wrong identity: %+v %v", recovered, err)
			}
			if old.Schema == 3 && (recovered.ArtifactHash != old.ArtifactHash || recovered.StaticRulesetHash != old.StaticRulesetHash) {
				t.Fatal("recovery invalidated the persisted snapshot")
			}
			bundle, err := CompileActivationSnapshot(recovered)
			if err != nil || !strings.Contains(bundle.InspectionSchema, "ct id : verdict") {
				t.Fatalf("unrepaired historical schema: %v", err)
			}
			prepare := PrepareM3Activation
			if domain.UsesNetworkServices(old.Config) {
				prepare = PrepareNetworkServicesActivation
			}
			next, _, _, err := prepare(old.Config, old.Generation+1, old.M2Options)
			if err != nil || next.Schema != 4 {
				t.Fatalf("new activation: schema=%d, error=%v", next.Schema, err)
			}
			if _, err := CompileActivationSnapshot(next); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestM3CorruptHistoricalSnapshotRemainsRejected(t *testing.T) {
	snapshot := readM3SnapshotFixture(t, "activation-schema3-m4")
	for name, damage := range map[string]func(*ActivationSnapshot){
		"unknown schema": func(s *ActivationSnapshot) { s.Schema = 99 },
		"configuration":  func(s *ActivationSnapshot) { s.Config.DefaultDeny = !s.Config.DefaultDeny },
		"cache epoch":    func(s *ActivationSnapshot) { s.M2Options.Epoch++ },
		"static rules":   func(s *ActivationSnapshot) { s.StaticRulesetHash = strings.Repeat("1", 64) },
		"proxy artifact": func(s *ActivationSnapshot) { s.ProxyArtifacts.RulesetID = "changed" },
	} {
		t.Run(name, func(t *testing.T) {
			corrupt := cloneActivationSnapshot(snapshot)
			damage(&corrupt)
			if _, err := upgradeActivationSnapshot(corrupt); err == nil {
				t.Fatal("corrupt persisted snapshot passed recovery")
			}
		})
	}
}

func TestM3RestoresV3OnV4ApplyFailure(t *testing.T) {
	old := readM3SnapshotFixture(t, "activation-schema3-ids")
	target, _, _, err := PrepareM3Activation(old.Config, old.Generation+1, old.M2Options)
	if err != nil {
		t.Fatal(err)
	}
	want, err := CompileActivationSnapshot(old)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "applied.json")
	if err := saveAppliedRuntimeSnapshot(statePath, old); err != nil {
		t.Fatal(err)
	}
	rules := &fakeBundleApplier{fail: true}
	controller, err := NewController(&fakeNetworkReconciler{}, rules, &fakeForwarding{}, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.ApplySnapshotPrepared(context.Background(), target); err == nil {
		t.Fatal("injected policy transaction failure was ignored")
	}
	if len(rules.bundles) != 2 || rules.bundles[1].PolicyTransaction != want.PolicyTransaction {
		t.Fatal("compensation did not restore exact v3 selector")
	}
	applied, exists, err := loadAppliedSnapshot(statePath)
	if err != nil || !exists || applied.Snapshot.ArtifactHash != old.ArtifactHash {
		t.Fatalf("rollback identity was lost, exists=%v err=%v", exists, err)
	}
}

func TestM3ReadsUnfinishedV3Journal(t *testing.T) {
	file := filepath.Join("testdata", "activation-journal-schema3.json")
	journal, exists, err := loadActivationState(file)
	if err != nil || !exists || !journal.PreviousKnown {
		t.Fatalf("baseline journal did not load: %v", err)
	}
	if journal.PreviousSnapshot.Schema != 3 || journal.DesiredSnapshot.Schema != 3 ||
		journal.PreviousGeneration == journal.DesiredGeneration {
		t.Fatal("journal lost a compiler input")
	}
}
