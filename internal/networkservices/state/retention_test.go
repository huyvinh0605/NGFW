package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func TestImmutableRetentionKeepsExactRootsAndReleasesCapacity(t *testing.T) {
	store, err := NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	var references []ns.ArtifactRef
	for i := 0; i < 128; i++ {
		ref, err := store.Put("intent", []byte(fmt.Sprintf("generation-%03d", i)))
		if err != nil {
			t.Fatal(err)
		}
		references = append(references, ref)
	}
	foreign := filepath.Join(store.Root, "foreign-file")
	if err := os.WriteFile(foreign, []byte("outside retention ownership"), 0600); err != nil {
		t.Fatal(err)
	}
	keep := []ns.ArtifactRef{references[12], references[127]}
	if err := store.ReclaimImmutable(keep); err != nil {
		t.Fatal(err)
	}
	for _, ref := range keep {
		if _, err := store.Read(ref); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Read(references[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retired artifact survived", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("foreign file removed", err)
	}
	if _, err := store.Put("intent", []byte("new generation")); err != nil {
		t.Fatal("capacity wasn't reclaimed", err)
	}
}
