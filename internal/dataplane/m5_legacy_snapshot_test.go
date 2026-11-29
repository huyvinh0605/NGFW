package dataplane

import (
	"os"
	"testing"
)

// An opt-in compatibility check against a read-only copy of the appliance's
// persisted pre-M5 snapshot. It executes no ip/nft or activation callback.
func TestM5AuthenticatesPersistedLegacySnapshot(t *testing.T) {
	path := os.Getenv("NGFW_M5_LEGACY_SNAPSHOT")
	if path == "" {
		t.Skip("appliance snapshot copy not supplied")
	}
	applied, exists, e := loadAppliedSnapshot(path)
	if e != nil || !exists || applied.Snapshot == nil {
		t.Fatalf("old appliance snapshot rejected: exists=%v error=%v", exists, e)
	}
	if applied.Config.NetworkServices != nil {
		t.Fatal("input is not a legacy snapshot")
	}
	if _, e := CompileActivationSnapshot(*applied.Snapshot); e != nil {
		t.Fatal("old M4 matcher/artifact integrity failed", e)
	}
	t.Logf("Authenticated legacy M4 snapshot schema=%d generation=%d", applied.Snapshot.Schema, applied.Snapshot.Generation)
}
