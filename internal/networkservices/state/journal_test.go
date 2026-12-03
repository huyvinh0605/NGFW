package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
)

func TestOuterJournalAuthenticatesExactLegacySnapshots(t *testing.T) {
	path := filepath.Join(privateTempDir(t), "not-created", "activation.json")
	j := &Journal{Path: path}
	if _, exists, e := j.Load(); exists || e != nil {
		t.Fatalf("missing WAL: %v %v", exists, e)
	}
	if _, e := os.Stat(filepath.Dir(path)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("absent startup probe created files")
	}
	old := config.Defaults()
	target := config.Defaults()
	target.MaxSessions++
	before, _, _, e := dataplane.PrepareM3Activation(old, 1, dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	after, _, _, e := dataplane.PrepareM3Activation(target, 2, dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	record := ActivationRecord{Schema: 1, Phase: "PREPARED", PreviousGeneration: 1, TargetGeneration: 2, PreviousConfig: old, TargetConfig: target, PreviousDataplane: before, TargetDataplane: after, WrittenAt: time.Now().UTC()}
	if e = j.Save(record); e != nil {
		t.Fatal(e)
	}
	record.Phase = "APPLYING"
	if e = j.Save(record); e != nil {
		t.Fatal(e)
	}
	loaded, exists, e := j.Load()
	if e != nil || !exists || loaded.PreviousDataplane.ArtifactHash != before.ArtifactHash || loaded.PreviousDataplane.M2Options.Epoch != before.M2Options.Epoch {
		t.Fatalf("lost rollback identity: %#v %v", loaded, e)
	}
	// Even with a recomputed outer checksum, a corrupt old dataplane artifact
	// must fail its own existing M4 integrity checks.
	record.PreviousDataplane.ArtifactHash = "bad"
	raw, _ := json.Marshal(record)
	body, _ := json.Marshal(journalEnvelope{Record: raw, SHA256: Digest(raw)})
	if e = os.WriteFile(path, body, 0600); e != nil {
		t.Fatal(e)
	}
	if _, exists, e = j.Load(); e == nil || !exists {
		t.Fatal("corrupt rollback accepted")
	}
}

func TestOuterJournalKeepsM5V3IdentityWithV4Target(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "dataplane", "testdata", "activation-schema3-m5.json"))
	if err != nil {
		t.Fatal(err)
	}
	var before dataplane.ActivationSnapshot
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	target := before.Config
	target.MaxSessions++
	after, _, _, err := dataplane.PrepareNetworkServicesActivation(target, before.Generation+1, before.M2Options)
	if err != nil {
		t.Fatal(err)
	}
	journal := Journal{Path: filepath.Join(privateTempDir(t), "activation.json")}
	record := ActivationRecord{Schema: 1, PreviousGeneration: before.Generation, TargetGeneration: after.Generation,
		PreviousConfig: before.Config, TargetConfig: target, PreviousDataplane: before, TargetDataplane: after,
		WrittenAt: time.Now().UTC()}
	for _, phase := range []string{"PREPARED", "APPLIED"} {
		record.Phase = phase
		if err := journal.Save(record); err != nil {
			t.Fatalf("save %s: %v", phase, err)
		}
		saved, exists, err := journal.Load()
		if err != nil || !exists || saved.PreviousDataplane.Schema != 3 || saved.TargetDataplane.Schema != 4 ||
			saved.PreviousDataplane.ArtifactHash != before.ArtifactHash || saved.PreviousDataplane.StaticRulesetHash != before.StaticRulesetHash {
			t.Fatalf("journal lost the previous activation identity in %s: %v", phase, err)
		}
	}
}
