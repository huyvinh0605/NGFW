//go:build linux

package requestworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection"
)

func TestLiveEffectiveSensorCoverage(t *testing.T) {
	if os.Getenv("NGFW_M4_LIVE") != "1" {
		t.Skip("set NGFW_M4_LIVE=1 on Linux with Suricata 7")
	}
	path := os.Getenv("NGFW_M4_WORKER_CONFIG")
	if err := ValidateHTTPCoverage(context.Background(), "/usr/bin/suricata", path, 4<<20, 4<<20+64<<10); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	insufficient := filepath.Join(t.TempDir(), "short-body.yaml")
	data = []byte(strings.Replace(string(data), "request-body-limit: 4mb", "request-body-limit: 1kb", 1))
	if err := os.WriteFile(insufficient, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateHTTPCoverage(context.Background(), "/usr/bin/suricata", insufficient, 256<<10, 320<<10); err == nil {
		t.Fatal("insufficient effective sensor coverage was accepted")
	}
}

func liveConfig(t *testing.T) (Config, SessionFactory) {
	t.Helper()
	if os.Getenv("NGFW_M4_LIVE") != "1" {
		t.Skip("set NGFW_M4_LIVE=1 on Linux with Suricata 7")
	}
	root, err := os.MkdirTemp("/tmp", "m4live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	configPath := os.Getenv("NGFW_M4_WORKER_CONFIG")
	if configPath == "" {
		configPath = "/etc/ngfw/request-gate/suricata.yaml"
	}
	factory, err := ProductionFactory(ProcessConfig{Binary: "/usr/bin/suricata", ConfigPath: configPath, RootDir: root, StartupTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile("/etc/ngfw/request-gate/rules/request-gate.rules")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rules)
	return Config{RootDir: root, WorkerCount: 2, QueueItems: 8, QueueBytes: 16 << 20, RequestTimeout: 10 * time.Second, RulesetID: "m4-builtin-v1", RulesetHash: hex.EncodeToString(sum[:])}, factory
}

func TestLiveSuricataInspectsBeginningMiddleAndEndOfBody(t *testing.T) {
	config, factory := liveConfig(t)
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var report []map[string]any
	for _, length := range []int{2 << 10, 48 << 10, 256 << 10, 4 << 20} {
		for _, position := range []int{0, length / 2, length - len("UNION SELECT")} {
			body := bytes.Repeat([]byte("x"), length)
			copy(body[position:], "UNION SELECT")
			id := fmt.Sprintf("%032x", len(report)+1)
			result, err := pool.Inspect(context.Background(), id, inspection.GateHTTPRequest{Method: "POST", Host: "coverage.example.test", Path: "/body", Body: body})
			if err != nil {
				t.Fatalf("size=%d position=%d: %v", length, position, err)
			}
			found := false
			for _, alert := range result.Inspection.Alerts {
				if alert.SignatureID == "9904003" {
					found = true
				}
			}
			report = append(report, map[string]any{"bytes": length, "position": position, "completed": result.Inspection.Completed, "coverage": result.Inspection.Coverage, "marker_detected": found, "duration_ms": result.Duration.Milliseconds()})
			if !found {
				writeLiveReport(t, "body-coverage.json", report)
				t.Fatalf("body marker missed at size=%d position=%d", length, position)
			}
		}
	}
	writeLiveReport(t, "body-coverage.json", report)
}

type liveControlledSession struct {
	*suricataSession
	ack chan<- int
	id  int
}

func (session *liveControlledSession) Run(ctx context.Context, pcap, output string) ([]byte, error) {
	data, err := os.ReadFile(pcap)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(data, []byte("/cancel-after-ack")) {
		// This test submits through the real command protocol and exposes the
		// ACK boundary before cancellation. Suricata still owns the file.
		if err := session.client.Submit(ctx, pcap, output); err != nil {
			return nil, err
		}
		session.ack <- session.id
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return session.suricataSession.Run(ctx, pcap, output)
}

func TestLiveWorkerCancellationAndReplacement100Cycles(t *testing.T) {
	config, factory := liveConfig(t)
	ack := make(chan int, 1)
	var starts [2]atomic.Int32
	wrapped := func(ctx context.Context, id int) (Session, error) {
		session, err := factory(ctx, id)
		if err != nil {
			return nil, err
		}
		starts[id].Add(1)
		return &liveControlledSession{suricataSession: session.(*suricataSession), ack: ack, id: id}, nil
	}
	pool, err := New(context.Background(), config, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var report []map[string]any
	for cycle := 0; cycle < 100; cycle++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := pool.Inspect(ctx, "cancel", inspection.GateHTTPRequest{Method: "GET", Host: "live.example.test", Path: "/cancel-after-ack"})
			done <- err
		}()
		var id int
		select {
		case id = <-ack:
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("no submit ACK")
		}
		healthyStarts := starts[1-id].Load()
		before := time.Now()
		cancel()
		<-done
		result, err := pool.Inspect(context.Background(), "healthy", inspection.GateHTTPRequest{Method: "GET", Host: "live.example.test", Path: "/healthy"})
		if err != nil || !result.Inspection.Completed {
			t.Fatalf("healthy request failed: %v", err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for pool.Stats().WorkersReady != 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if pool.Stats().WorkersReady != 2 || starts[1-id].Load() != healthyStarts {
			t.Fatal("replacement failed or retired healthy sensor")
		}
		report = append(report, map[string]any{"cycle": cycle, "retired_worker": id, "recovery_ms": time.Since(before).Milliseconds(), "healthy_completed": true, "restarts": pool.Stats().Restarts})
	}
	writeLiveReport(t, "worker-recovery-100.json", report)
}

func writeLiveReport(t *testing.T, name string, value any) {
	t.Helper()
	if root := os.Getenv("NGFW_M4_REPORT_DIR"); root != "" {
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
