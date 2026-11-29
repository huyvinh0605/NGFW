//go:build linux

package keepalived

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha/readiness"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func TestNativeKeepalivedConfigAndReadiness(t *testing.T) {
	dir := os.Getenv("NGFW_M5_KEEPALIVED_NATIVE")
	if dir == "" {
		t.Skip("explicit private namespace lab only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root in test namespace required")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e := os.Readlink("/proc/self/ns/" + kind)
		host, he := os.Readlink("/proc/1/ns/" + kind)
		if e != nil || he != nil || self == host {
			t.Fatal("refusing host namespace", kind)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	defer cancel()
	checks := map[string]bool{}
	measurements := map[string]int64{}
	defer func() {
		raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "measurements": measurements, "configured_helper_uid": 60001, "configured_helper_gid": 60001}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "native-results.json"), raw, 0600)
	}()
	check := func(name string, ok bool) {
		t.Helper()
		checks[name] = ok
		if !ok {
			t.Fatal(name)
		}
	}
	write := func(path string, raw []byte, mode os.FileMode) {
		t.Helper()
		if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, raw, mode); e != nil {
			t.Fatal(e)
		}
	}
	unit := "/etc/systemd/system/ngfw-keepalived.service"
	write(unit, []byte("# Native preflight fixture only; not installed or started by systemd.\n"), 0644)
	manifest := ex.InstalledProfileManifest{Schema: 1, ID: ex.KeepalivedProfileID, Version: "1:2.2.8-1build2", NativeVerified: true, Files: map[string]string{}}
	for _, p := range []string{"/usr/sbin/keepalived", unit, readiness.HelperPath} {
		raw, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		manifest.Files[p] = state.Digest(raw)
	}
	raw, _ := json.Marshal(manifest)
	write(ex.KeepalivedProfileManifest, raw, 0600)
	profile := ex.KeepalivedInstalledProfile{}
	check("exact_profile_helper_account_accepted", profile.Verify(ctx) == nil)
	runner := runnerFunc(func(ctx context.Context, c ex.Command) (ex.Result, error) {
		if c.Tool != ex.Keepalived || c.Phase != ex.Prepare {
			return ex.Result{}, fmt.Errorf("unexpected native command")
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/keepalived", c.Args...)
		var out, diag bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &diag
		e := cmd.Run()
		result := ex.Result{Stdout: out.Bytes(), Stderr: diag.Bytes(), HadStderr: diag.Len() > 0}
		if x, ok := e.(*exec.ExitError); ok {
			result.ExitCode = x.ExitCode()
			e = nil
		}
		if result.ExitCode != 0 || result.HadStderr || len(result.Stdout) != 0 {
			t.Logf("native config-test: exit=%d stdout=%s stderr=%s", result.ExitCode, result.Stdout, result.Stderr)
		}
		return result, e
	})
	a, e := state.NewArtifactStore(filepath.Join(dir, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	c := syncFixture()
	// Neither member explicitly tracks the other's interface: withdrawing ha1
	// when only eth2 fails must come from sync-group propagation.
	for _, variant := range []string{"default", "preempt-delay", "single"} {
		v := c
		v.NetworkServices = domain.CloneNetworkServices(c.NetworkServices)
		if variant == "preempt-delay" {
			for i := range v.NetworkServices.HA.Groups {
				v.NetworkServices.HA.Groups[i].Preempt = true
				v.NetworkServices.HA.Groups[i].PreemptDelaySeconds = 2
			}
		}
		if variant == "single" {
			v.NetworkServices.HA.Groups = v.NetworkServices.HA.Groups[:1]
			v.NetworkServices.HA.SyncGroups = nil
		}
		p, e := PrepareConfig(ctx, v, RenderBindings{Generation: 7}, a, runner, profile)
		if e != nil {
			t.Fatalf("native syntax %s: %v", variant, e)
		}
		raw, e := a.Read(p.Config)
		if e != nil {
			t.Fatal(e)
		}
		write(filepath.Join(dir, "rendered-"+variant+".conf"), raw, 0600)
		check("native_syntax_"+variant, true)
	}
	if e := os.Rename(readiness.HelperPath, readiness.HelperPath+".saved"); e != nil {
		t.Fatal(e)
	}
	_, e = PrepareConfig(ctx, c, RenderBindings{Generation: 7}, a, runner, profile)
	check("missing_exact_helper_rejected", e != nil)
	if e := os.Rename(readiness.HelperPath+".saved", readiness.HelperPath); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(readiness.HelperPath, 0644); e != nil {
		t.Fatal(e)
	}
	check("nonexecutable_helper_rejected", profile.Verify(ctx) != nil)
	if e := os.Chmod(readiness.HelperPath, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Dir(readiness.HelperPath), 0700); e != nil {
		t.Fatal(e)
	}
	check("inaccessible_helper_directory_rejected", profile.Verify(ctx) != nil)
	if e := os.Chmod(filepath.Dir(readiness.HelperPath), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(filepath.Dir(readiness.HelperPath), 0, 60001); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Dir(readiness.HelperPath), 0701); e != nil {
		t.Fatal(e)
	}
	check("matching_group_without_execute_rejected", profile.Verify(ctx) != nil)
	if e := os.Chmod(filepath.Dir(readiness.HelperPath), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(filepath.Dir(readiness.HelperPath), 0, 0); e != nil {
		t.Fatal(e)
	}
	passwd, e := os.ReadFile("/etc/passwd")
	if e != nil {
		t.Fatal(e)
	}
	var without []string
	for _, line := range strings.Split(string(passwd), "\n") {
		if !strings.HasPrefix(line, "ngfw-ha:") {
			without = append(without, line)
		}
	}
	write("/etc/passwd", []byte(strings.Join(without, "\n")), 0644)
	check("missing_account_rejected", profile.Verify(ctx) != nil)
	write("/etc/passwd", passwd, 0644)
	check("profile_recovered", profile.Verify(ctx) == nil)

	prepared, e := PrepareConfig(ctx, c, RenderBindings{Generation: 7}, a, runner, profile)
	if e != nil {
		t.Fatal(e)
	}
	active := RuntimeDirectory + "/keepalived.conf"
	publish := func(p PreparedConfig) {
		t.Helper()
		raw, e := a.Read(p.Config)
		if e != nil {
			t.Fatal(e)
		}
		write(active, raw, 0600)
	}
	publish(prepared)
	if e := syscall.Mkfifo(EventsPath, 0600); e != nil {
		t.Fatal(e)
	}
	fd, e := syscall.Open(EventsPath, syscall.O_RDWR|syscall.O_NONBLOCK, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fd)
	log, e := os.Create(filepath.Join(dir, "daemon.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, "/usr/sbin/keepalived", "--dont-fork", "--dont-respawn", "--log-console", "-P", "-f", active, "-p", RuntimeDirectory+"/master.pid", "-r", RuntimeDirectory+"/vrrp.pid")
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }()
	addresses := func() string {
		raw, e := exec.CommandContext(ctx, "ip", "-4", "-j", "address", "show").Output()
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	allVIPs := func() bool {
		s := addresses()
		return strings.Contains(s, "10.10.0.10") && strings.Contains(s, "10.11.0.10")
	}
	noVIPs := func() bool {
		s := addresses()
		return !strings.Contains(s, "10.10.0.10") && !strings.Contains(s, "10.11.0.10")
	}
	wait := func(name string, limit time.Duration, predicate func() bool) {
		t.Helper()
		deadline := time.Now().Add(limit)
		for time.Now().Before(deadline) {
			if predicate() {
				check(name, true)
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
		check(name, false)
	}
	hold := func(name string, duration time.Duration, predicate func() bool) {
		t.Helper()
		deadline := time.Now().Add(duration)
		for time.Now().Before(deadline) {
			if !predicate() {
				check(name, false)
			}
			time.Sleep(60 * time.Millisecond)
		}
		check(name, true)
	}
	hold("no_readiness_never_acquires_vips", 5*time.Second, noVIPs)
	boot, e := readiness.BootID()
	if e != nil {
		t.Fatal(e)
	}
	file := state.RuntimeFile{Path: readiness.Path, GroupID: 60001}
	clock := ns.SystemClock{}
	var generation atomic.Uint64
	generation.Store(7)
	writeReady := func() error {
		r := readiness.ReadyRecord{Schema: 1, BootID: boot, Generation: ns.Generation(generation.Load()), WrittenAt: clock.Now().UTC(), MonotonicNS: clock.BoottimeNS(), Ready: true, Dependencies: map[string]bool{"ENGINE": true, "M1": true}}
		raw, _ := json.Marshal(r)
		return file.Publish(raw)
	}
	if e := writeReady(); e != nil {
		t.Fatal(e)
	}
	// Exercise the actual descriptor reader during repeated atomic replacements.
	// A reader may use either complete inode, never fail merely because rename
	// landed between a pathname metadata read and open.
	var stress sync.WaitGroup
	stress.Add(1)
	publication := make(chan error, 1)
	go func() {
		defer stress.Done()
		for i := 0; i < 1000; i++ {
			if e := writeReady(); e != nil {
				publication <- e
				return
			}
		}
		publication <- nil
	}()
	defer stress.Wait()
	for i := 0; i < 2000; i++ {
		if _, e := readiness.ReadRecord(readiness.Path); e != nil {
			t.Fatal("atomic readiness read", e)
		}
	}
	stress.Wait()
	check("atomic_heartbeat_replacement_reads", <-publication == nil)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if e := writeReady(); e != nil {
					return
				}
			}
		}
	}()
	stopped := false
	stop := func() {
		if !stopped {
			close(done)
			wg.Wait()
			stopped = true
		}
	}
	defer stop()
	wait("fresh_readiness_acquires_both_vips", 7*time.Second, allVIPs)
	// The fixed helper runs unprivileged; inspect the credential configuration
	// in native JSON and retain the native state independently of FIFO events.
	signumRaw, e := exec.CommandContext(ctx, "/usr/sbin/keepalived", "--signum=JSON").Output()
	if e != nil {
		t.Fatal(e)
	}
	signum, e := strconv.Atoi(strings.TrimSpace(string(signumRaw)))
	if e != nil {
		t.Fatal(e)
	}
	dump := func(name string) {
		t.Helper()
		dumpPath := filepath.Join(os.TempDir(), "keepalived.json")
		_ = os.Remove(dumpPath)
		if e := cmd.Process.Signal(syscall.Signal(signum)); e != nil {
			t.Fatal(e)
		}
		wait("json_"+name, 3*time.Second, func() bool {
			raw, e := os.ReadFile(dumpPath)
			if e != nil || !json.Valid(raw) {
				return false
			}
			states, e := DecodeSnapshot(raw)
			if e != nil || len(states) != 2 {
				t.Fatalf("native state decode: %v %+v", e, states)
			}
			for _, s := range states {
				if strings.HasPrefix(name, "master") && (s.State != StateMaster || !s.VIPSet) {
					t.Fatalf("unexpected master snapshot: %+v", s)
				}
				if strings.HasPrefix(name, "fault") && (s.State != StateFault || s.VIPSet) {
					t.Fatalf("unexpected fault snapshot: %+v", s)
				}
			}
			write(filepath.Join(dir, name+".json"), raw, 0600)
			return true
		})
	}
	dump("master-generation7")
	if out, e := exec.CommandContext(ctx, "ip", "link", "set", "eth2", "down").CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	wait("sync_interface_loss_withdraws_both_vips", 3*time.Second, noVIPs)
	if out, e := exec.CommandContext(ctx, "ip", "link", "set", "eth2", "up").CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	wait("sync_interface_recovery", 7*time.Second, allVIPs)
	next, e := PrepareConfig(ctx, c, RenderBindings{Generation: 8}, a, runner, profile)
	if e != nil {
		t.Fatal(e)
	}
	publish(next)
	if e := cmd.Process.Signal(syscall.SIGHUP); e != nil {
		t.Fatal(e)
	}
	wait("reload_generation8_rejects_generation7_readiness", 4*time.Second, noVIPs)
	hold("old_ready_result_not_reused", 1500*time.Millisecond, noVIPs)
	generation.Store(8)
	wait("generation8_readiness_recovers", 7*time.Second, allVIPs)
	dump("master-generation8")
	stop()
	lastReady, e := readiness.ReadRecord(readiness.Path)
	if e != nil {
		t.Fatal(e)
	}
	wait("stale_readiness_withdraws_vips", 8*time.Second, noVIPs)
	measurements["expired_record_age_ms"] = (clock.BoottimeNS() - lastReady.MonotonicNS) / int64(time.Millisecond)
	check("expiry_within_bound", measurements["expired_record_age_ms"] >= readiness.MaxAge.Milliseconds() && measurements["expired_record_age_ms"] < (readiness.MaxAge+3*time.Second).Milliseconds())
	dump("fault-expired-generation8")
	buffer := make([]byte, 8192)
	n, e := syscall.Read(fd, buffer)
	if e != nil && e != syscall.EAGAIN {
		t.Fatal(e)
	}
	if n > 0 {
		write(filepath.Join(dir, "events.txt"), buffer[:n], 0600)
		for _, line := range strings.Split(strings.TrimSuffix(string(buffer[:n]), "\n"), "\n") {
			if _, e := DecodeEvent([]byte(line)); e != nil {
				t.Fatalf("native FIFO decode: %s %v", line, e)
			}
		}
	}
	check("native_fifo_events", n > 0)
	// Stop the dedicated daemon and verify it leaves ordinary addresses intact.
	_ = cmd.Process.Signal(syscall.SIGTERM)
	wait("stop_keeps_ordinary_addresses", 3*time.Second, func() bool {
		s := addresses()
		return noVIPs() && strings.Contains(s, "10.10.0.1") && strings.Contains(s, "10.11.0.1")
	})
}
