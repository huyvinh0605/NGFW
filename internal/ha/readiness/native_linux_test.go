//go:build linux

package readiness

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func TestNativeReadinessHelperWithinIsolatedNamespace(t *testing.T) {
	if os.Getenv("NGFW_M5_READINESS_NATIVE") != "1" {
		t.Skip("explicit isolated namespace lab only")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e1 := os.Readlink("/proc/self/ns/" + kind)
		host, e2 := os.Readlink("/proc/1/ns/" + kind)
		if e1 != nil || e2 != nil || self == host {
			t.Fatal("refusing host namespace", kind)
		}
	}
	if os.Geteuid() != 0 {
		t.Fatal("root test namespace required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, args := range [][]string{{"--make-rprivate", "/"}, {"-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"}} {
		if out, e := exec.CommandContext(ctx, "mount", args...).CombinedOutput(); e != nil {
			t.Fatal(e, string(out))
		}
	}
	defer func() { _ = exec.Command("umount", "/run").Run() }()
	if e := os.MkdirAll(filepath.Dir(Path), 0755); e != nil {
		t.Fatal(e)
	}
	helper := filepath.Join(filepath.Dir(Path), "ngfw-ha-health")
	binary, e := os.ReadFile(os.Getenv("NGFW_M5_HEALTH_BINARY"))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(helper, binary, 0755); e != nil {
		t.Fatal(e)
	}
	checks := map[string]bool{}
	defer func() {
		if path := os.Getenv("NGFW_M5_READINESS_OUTPUT"); path != "" {
			raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "helper_uid": 60001, "helper_gid": 60001, "path": Path}, "", "  ")
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Error(e)
			}
		}
	}()
	check := func(name string, ok bool) {
		t.Helper()
		checks[name] = ok
		if !ok {
			t.Fatal(name)
		}
	}
	invoke := func(gid uint32, args ...string) bool {
		t.Helper()
		c := exec.CommandContext(ctx, helper, args...)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 60001, Gid: gid, Groups: []uint32{}}}
		out, e := c.CombinedOutput()
		if len(out) != 0 {
			t.Fatal("helper exposed diagnostics", string(out))
		}
		return e == nil
	}
	file := state.RuntimeFile{Path: Path, GroupID: 60001}
	clock := ns.SystemClock{}
	_, e = BootID()
	if e != nil {
		t.Fatal(e)
	}
	a := Authority{Generation: 7, Verified: true, Dependencies: map[string]bool{"ENGINE": true, "M1": true, "FRR": true, "HAPROXY": false}}
	sink, e := NewSink(Options{Clock: clock, BootID: BootID, Authority: func(context.Context) (Authority, error) { return a, nil }, Publisher: file})
	if e != nil {
		t.Fatal(e)
	}
	check("missing_record_rejected", !invoke(60001, "--generation", "7"))
	check("publish_ready", sink.Publish(ctx, 7, true) == nil)
	check("unprivileged_fresh_record_accepted", invoke(60001, "--generation", "7", "--dependencies", "ENGINE,M1,FRR"))
	check("unhealthy_tracked_dependency_rejected", !invoke(60001, "--generation", "7", "--dependencies", "ENGINE,M1,HAPROXY"))
	check("other_generation_rejected", !invoke(60001, "--generation", "8"))
	check("unknown_dependency_rejected", !invoke(60001, "--generation", "7", "--dependencies", "API"))
	check("other_group_cannot_read", !invoke(60002, "--generation", "7"))
	before, e := os.ReadFile(Path)
	if e != nil {
		t.Fatal(e)
	}
	check("reader_is_read_only", invoke(60001, "--generation", "7") && func() bool {
		after, e := os.ReadFile(Path)
		return e == nil && state.Digest(before) == state.Digest(after)
	}())
	base, e := ReadRecord(Path)
	if e != nil {
		t.Fatal(e)
	}
	write := func(v ReadyRecord) {
		t.Helper()
		raw, _ := json.Marshal(v)
		if e := file.Publish(raw); e != nil {
			t.Fatal(e)
		}
	}
	v := base
	v.MonotonicNS = clock.BoottimeNS() - int64(6*time.Second)
	write(v)
	check("expired_record_rejected", !invoke(60001, "--generation", "7"))
	v = base
	v.MonotonicNS = clock.BoottimeNS() + int64(time.Second)
	write(v)
	check("future_record_rejected", !invoke(60001, "--generation", "7"))
	v = base
	v.BootID = "00000000-0000-0000-0000-000000000000"
	write(v)
	check("other_boot_rejected", !invoke(60001, "--generation", "7"))
	write(base)
	a.InFlight = true
	check("inflight_publish_invalidates", sink.Publish(ctx, 7, true) != nil && !invoke(60001, "--generation", "7"))
	a.InFlight = false
	check("new_generation_not_accepted", sink.Publish(ctx, 8, true) != nil && !invoke(60001, "--generation", "8"))
	check("immediate_false_publication", sink.Publish(ctx, 7, false) == nil && !invoke(60001, "--generation", "7"))
	check("recover_ready", sink.Publish(ctx, 7, true) == nil && invoke(60001, "--generation", "7"))
	if e = os.Chmod(Path, 0660); e != nil {
		t.Fatal(e)
	}
	check("group_writable_file_rejected", !invoke(60001, "--generation", "7"))
	if e = os.Chmod(Path, 0640); e != nil {
		t.Fatal(e)
	}
	check("invalid_cli_rejected", !invoke(60001, "--generation", "7", "--execute", "anything"))
	if e = file.Publish([]byte(`{"schema":1,"ready":true}`)); e != nil {
		t.Fatal(e)
	}
	check("partial_record_rejected", !invoke(60001, "--generation", "7"))
	if e = os.Remove(Path); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(helper, Path); e != nil {
		t.Fatal(e)
	}
	check("symlink_rejected", !invoke(60001, "--generation", "7"))
}
