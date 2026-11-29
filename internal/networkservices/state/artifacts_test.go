package state

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func privateTempDir(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if e := os.Chmod(directory, 0700); e != nil {
		t.Fatal(e)
	}
	return directory
}

func TestArtifactsAreImmutableVerifiedAndLazy(t *testing.T) {
	root := filepath.Join(privateTempDir(t), "absent")
	s, e := NewArtifactStore(root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("constructor performed IO")
	}
	data := []byte("router ospf\n")
	ref, e := s.Put("frr", data)
	if e != nil {
		t.Fatal(e)
	}
	copy, e := s.Read(ref)
	if e != nil || !bytes.Equal(copy, data) {
		t.Fatalf("read=%q %v", copy, e)
	}
	if _, e = s.Put("frr", data); e != nil {
		t.Fatal("idempotent write failed", e)
	}
	if _, e = s.Read(ns.ArtifactRef{RelativePath: "../foreign", SHA256: ref.SHA256}); e == nil {
		t.Fatal("traversal accepted")
	}
	path, _ := s.Path(ref)
	if e = os.WriteFile(path, []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Read(ref); e == nil {
		t.Fatal("corrupt artifact accepted")
	}
	if _, e = s.Put("frr", data); e == nil {
		t.Fatal("corrupt existing artifact was silently overwritten")
	}
}
