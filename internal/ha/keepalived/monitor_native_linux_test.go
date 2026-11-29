//go:build linux

package keepalived

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha/readiness"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"golang.org/x/sys/unix"
)

func TestNativeKeepalivedMonitor(t *testing.T) {
	dir := os.Getenv("NGFW_M5_KEEPALIVED_NATIVE")
	if dir == "" {
		t.Skip("explicit private namespace only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root in private namespace required")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e := os.Readlink("/proc/self/ns/" + kind)
		host, he := os.Readlink("/proc/1/ns/" + kind)
		if e != nil || he != nil || self == host {
			t.Fatal("refusing host namespace")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	checks := map[string]bool{}
	measurements := map[string]any{}
	defer func() {
		raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "measurements": measurements, "service_transport": "private process service; guard and Running authority fixtures"}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "monitor-results.json"), raw, 0600)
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
	// Readiness helper traverses /run/ngfw-m5; only the dump child is 0700.
	if e := os.MkdirAll(RuntimeDirectory, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Dir(DumpPath), 0700); e != nil {
		t.Fatal(e)
	}
	write(DumpPath, nil, 0600)
	if e := unix.Mkfifo(EventsPath, 0600); e != nil {
		t.Fatal(e)
	}
	unit := "/etc/systemd/system/ngfw-keepalived.service"
	write(unit, []byte("# Native monitor fixture only, not an installed unit\n"), 0644)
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
	runner := runnerFunc(func(ctx context.Context, c ex.Command) (ex.Result, error) {
		if c.Tool != ex.Keepalived {
			return ex.NewRunner().Run(ctx, c)
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/keepalived", c.Args...)
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		e := cmd.Run()
		r := ex.Result{Stdout: out.Bytes(), Stderr: diag.Bytes(), HadStderr: diag.Len() > 0}
		if e != nil && cmd.ProcessState != nil {
			r.ExitCode = cmd.ProcessState.ExitCode()
		}
		return r, e
	})
	log, e := os.OpenFile(filepath.Join(dir, "monitor-daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	service := &nativeHAService{log: log}
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = service.Ensure(stop, ex.KeepalivedService, ex.Stop)
	}()
	clock := ns.SystemClock{}
	kernel := observer.IPObserver{Runner: runner}
	runtime, e := NewRuntime(RuntimeOptions{Services: service, Kernel: kernel, Clock: clock, Dump: ProtectedDump{}, Processes: PIDFDSource{Runner: runner, Services: service}})
	if e != nil {
		t.Fatal(e)
	}
	artifacts, e := state.NewArtifactStore(filepath.Join(dir, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewKeepalivedBackend(Options{Runner: runner, Services: service, Artifacts: artifacts, Clock: clock, Publisher: FilePublication{}, Runtime: runtime, Kernel: kernel, Installed: ex.KeepalivedInstalledProfile{}, Journal: &state.Journal{Path: filepath.Join(dir, "activation.json")}, Guard: &testFence{}, Readiness: FileReadinessGate{Clock: clock, BootID: readiness.BootID}, Profile: ex.KeepalivedProfileID})
	if e != nil {
		t.Fatal(e)
	}
	previous, e := b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	old := fixture()
	old.NetworkServices = nil
	h := &harness{b: b, clock: &testClock{boot: 1}}
	h.wal(t, old, c, previous, p)
	boot, e := readiness.BootID()
	if e != nil {
		t.Fatal(e)
	}
	file := state.RuntimeFile{Path: readiness.Path, GroupID: 60001}
	var ready atomic.Bool
	writeReady := func() error {
		value := ready.Load()
		r := readiness.ReadyRecord{Schema: 1, BootID: boot, Generation: 2, WrittenAt: clock.Now().UTC(), MonotonicNS: clock.BoottimeNS(), Ready: value, Dependencies: map[string]bool{"ENGINE": value, "M1": value}}
		raw, _ := json.Marshal(r)
		return file.Publish(raw)
	}
	if e := writeReady(); e != nil {
		t.Fatal(e)
	}
	heartbeat, stopHeartbeat := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeat.Done():
				return
			case <-ticker.C:
				_ = writeReady()
			}
		}
	}()
	defer func() { stopHeartbeat(); wg.Wait() }()
	if _, e = b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = b.Verify(ctx, p); e != nil {
		t.Fatal(e)
	}
	source := ProtectedEvents{}
	one, e := source.Open(ctx)
	if e != nil {
		t.Fatal(e)
	}
	_, e = source.Open(ctx)
	check("exclusive_fifo_reader_lock", e != nil)
	_ = one.Close()
	var busy atomic.Bool
	var reads atomic.Uint64
	reader := statusReaderFunc(func(ctx context.Context) (domain.HAStatus, error) { reads.Add(1); return b.Status(ctx) })
	m, e := NewMonitor(MonitorOptions{Backend: reader, Events: source, Clock: clock, Authority: func(context.Context) (StatusAuthority, error) {
		return StatusAuthority{Generation: 2, ConfigDigest: ns.ConfigDigest(c), InFlight: busy.Load()}, nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Configure(c, 2); e != nil {
		t.Fatal(e)
	}
	worker, stopWorker := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- m.Run(worker) }()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			stopWorker()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Error("monitor did not join")
			}
		})
	}
	defer stop()
	waitRole := func(name, role string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			s, e := m.Status(ctx)
			if e == nil && len(s.Groups) == 1 && s.Groups[0].State == role {
				raw, _ := json.MarshalIndent(s, "", "  ")
				write(filepath.Join(dir, name+".json"), raw, 0600)
				check(name, true)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: status=%+v err=%v stats=%+v", name, s, e, m.Stats())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitRole("cached_initial_fault", "FAULT")
	check("worker_opens_real_protected_fifo", m.Stats().FIFOState == "CONNECTED")
	ready.Store(true)
	if e = writeReady(); e != nil {
		t.Fatal(e)
	}
	waitRole("cached_master_from_json_kernel", "MASTER")
	check("real_daemon_fifo_records_consumed", m.Stats().Records > 0)
	before := reads.Load()
	for i := 0; i < 100; i++ {
		_, _ = m.Status(ctx)
	}
	check("browser_style_reads_do_not_invoke_backend", reads.Load() == before)
	ready.Store(false)
	_ = writeReady()
	waitRole("cached_fault_vip_withdrawn", "FAULT")
	writeFIFO := func(payload []byte) {
		t.Helper()
		fd, e := unix.Open(EventsPath, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if e != nil {
			t.Fatal(e)
		}
		defer unix.Close(fd)
		deadline := time.Now().Add(2 * time.Second)
		for len(payload) > 0 {
			n, e := unix.Write(fd, payload)
			if e != nil && e != unix.EAGAIN {
				t.Fatal(e)
			}
			if n > 0 {
				payload = payload[n:]
			}
			if time.Now().After(deadline) {
				t.Fatal("FIFO writer timed out")
			}
			if n <= 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	records := m.Stats().Records
	writeFIFO([]byte("INSTANCE \"ngfw_vrrp_ha1\" MASTER 100\n"))
	deadline := time.Now().Add(3 * time.Second)
	for m.Stats().Records == records && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	check("valid_but_false_master_hint_consumed", m.Stats().Records > records)
	waitRole("false_master_hint_keeps_json_fault", "FAULT")
	writeFIFO([]byte(strings.Repeat("x", maxEventBytes+32) + "\nINSTANCE \"ngfw_vrrp_ha1\" FAULT 100\n"))
	deadline = time.Now().Add(4 * time.Second)
	for m.Stats().Overflows == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	check("overlong_fifo_record_bounded", m.Stats().Overflows > 0)
	waitRole("resnapshot_after_malformed_fifo", "FAULT")
	// Daemon retains its old FIFO descriptor. The new FIFO has no producer:
	// observation must recover a later role change via periodic JSON/kernel.
	if e = os.Rename(EventsPath, EventsPath+".old"); e != nil {
		t.Fatal(e)
	}
	if e = unix.Mkfifo(EventsPath, 0600); e != nil {
		t.Fatal(e)
	}
	records = m.Stats().Records
	ready.Store(true)
	_ = writeReady()
	waitRole("master_recovers_with_daemon_fifo_lost", "MASTER")
	check("lost_fifo_recovery_used_no_new_events", m.Stats().Records == records)
	busy.Store(true)
	m.Invalidate(2)
	deadline = time.Now().Add(3 * time.Second)
	for m.Stats().Failures == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	s, e := m.Status(ctx)
	check("inflight_authority_cannot_publish_green", e != nil && !s.Subsystem.Applied && !s.Subsystem.Operational)
	busy.Store(false)
	m.Invalidate(2)
	waitRole("authority_recovers_current_generation", "MASTER")
	stats := m.Stats()
	measurements["enabled_monitor_stats"] = stats
	stop()
	readsAtStop := reads.Load()
	for i := 0; i < 100; i++ {
		s, e := m.Status(ctx)
		if e == nil || s.Subsystem.State != "UNKNOWN" {
			t.Fatal("stopped cache green", s, e)
		}
	}
	check("cancel_joins_and_reads_stay_in_memory", reads.Load() == readsAtStop)
	// Validate all path checks while the worker is closed, before touching the
	// namespace-only FIFO. No host path or daemon configuration is changed.
	if e = service.Ensure(ctx, ex.KeepalivedService, ex.Stop); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(EventsPath, 0644); e != nil {
		t.Fatal(e)
	}
	_, e = source.Open(ctx)
	check("public_fifo_rejected", e != nil)
	if e = os.Chmod(EventsPath, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(EventsPath, EventsPath+".saved"); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(EventsPath+".saved", EventsPath); e != nil {
		t.Fatal(e)
	}
	_, e = source.Open(ctx)
	check("symlink_fifo_rejected", e != nil)
	_ = os.Remove(EventsPath)
	write(EventsPath, []byte("regular file"), 0600)
	_, e = source.Open(ctx)
	check("regular_file_not_fifo_rejected", e != nil)
	_ = os.Remove(EventsPath)
	if e = os.Rename(EventsPath+".saved", EventsPath); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(EventsPath, EventsPath+".link"); e != nil {
		t.Fatal(e)
	}
	_, e = source.Open(ctx)
	check("hardlinked_fifo_rejected", e != nil)
	_ = os.Remove(EventsPath + ".link")
	m.Close()
}

type statusReaderFunc func(context.Context) (domain.HAStatus, error)

func (f statusReaderFunc) Status(ctx context.Context) (domain.HAStatus, error) { return f(ctx) }
