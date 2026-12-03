package runtimemetrics

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestPrivateSnapshotAndJoinedShutdown(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "runtime.json")
	stop, err := Start(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot Snapshot
	if err := json.Unmarshal(before, &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.PID != os.Getpid() || snapshot.Goroutines == 0 || snapshot.MemoryTotal == 0 || snapshot.SchemaVersion != 1 {
		t.Fatalf("incomplete runtime snapshot: %+v", snapshot)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("runtime snapshot permissions: %v %v", info, err)
	}
	time.Sleep(1100 * time.Millisecond)
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("writer continued after stop returned")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary snapshot leaked: %v %v", entries, err)
	}
}

func TestDisabledAndInvalidDestinations(t *testing.T) {
	stop, err := Start(context.Background(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	root := t.TempDir()
	for _, path := range []string{"relative.json", root, filepath.Join(root, "missing", "runtime.json")} {
		if stop, err := Start(context.Background(), path, nil); err == nil {
			stop()
			t.Errorf("invalid destination accepted: %s", path)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, filepath.Join(root, "cancelled.json"), nil); err == nil {
		t.Fatal("cancelled exporter started")
	}
	if _, err := os.Stat(filepath.Join(root, "cancelled.json")); !os.IsNotExist(err) {
		t.Fatal("cancelled exporter wrote a file")
	}
}
