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
	"github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

// This transport controls an actual daemon only in an explicit private lab.
// It substitutes for systemd; it is not proof of installed unit permissions.
type nativeHAService struct {
	cmd          *exec.Cmd
	done         chan struct{}
	running      atomic.Bool
	ignoreReload bool
	log          *os.File
}

func (s *nativeHAService) Inspect(ctx context.Context, id ex.ServiceID) (ex.ServiceState, error) {
	if id != ex.KeepalivedService {
		return ex.ServiceState{}, fmt.Errorf("foreign unit")
	}
	r := ex.ServiceState{Loaded: true, Active: s.running.Load()}
	if r.Active {
		r.PID = s.cmd.Process.Pid
		var e error
		r.CGroup, e = processCGroup(r.PID)
		if e != nil {
			return r, e
		}
	}
	return r, ctx.Err()
}
func (s *nativeHAService) Ensure(ctx context.Context, id ex.ServiceID, a ex.ServiceAction) error {
	if id != ex.KeepalivedService {
		return fmt.Errorf("foreign unit")
	}
	switch a {
	case ex.Start:
		if s.running.Load() {
			return fmt.Errorf("already running")
		}
		s.cmd = exec.Command("/usr/sbin/keepalived", "--dont-fork", "--dont-respawn", "--log-console", "-P", "-f", ConfigPath, "-p", RuntimeDirectory+"/master.pid", "-r", RuntimeDirectory+"/vrrp.pid")
		s.cmd.Env = append(os.Environ(), "TMPDIR="+filepath.Dir(DumpPath))
		s.cmd.Stdout, s.cmd.Stderr = s.log, s.log
		s.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
		if e := s.cmd.Start(); e != nil {
			return e
		}
		s.done = make(chan struct{})
		s.running.Store(true)
		cmd, done := s.cmd, s.done
		go func() { _ = cmd.Wait(); s.running.Store(false); close(done) }()
		// Wait until VRRP child exists and the parent's signal handlers are up.
		for {
			if !s.running.Load() {
				return fmt.Errorf("daemon exited at startup")
			}
			if b, e := os.ReadFile(RuntimeDirectory + "/vrrp.pid"); e == nil {
				if p, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil && p > 0 {
					time.Sleep(30 * time.Millisecond)
					return nil
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
	case ex.Reload:
		if s.ignoreReload {
			return nil
		}
		if !s.running.Load() {
			return fmt.Errorf("reload of stopped daemon")
		}
		return s.cmd.Process.Signal(syscall.SIGHUP)
	case ex.Stop:
		if !s.running.Load() {
			return nil
		}
		if e := s.cmd.Process.Signal(syscall.SIGTERM); e != nil {
			return e
		}
		select {
		case <-s.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return fmt.Errorf("unknown action")
}

func TestNativeKeepalivedLifecycle(t *testing.T) {
	dir := os.Getenv("NGFW_M5_KEEPALIVED_NATIVE")
	if dir == "" {
		t.Skip("explicit private namespace only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root in private lab required")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e := os.Readlink("/proc/self/ns/" + kind)
		host, he := os.Readlink("/proc/1/ns/" + kind)
		if e != nil || he != nil || self == host {
			t.Fatal("refusing host namespace", kind)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	checks := map[string]bool{}
	defer func() {
		raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "service_transport": "private process transport; no systemd unit installed"}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "lifecycle-results.json"), raw, 0600)
	}()
	check := func(name string, ok bool) {
		t.Helper()
		checks[name] = ok
		if !ok {
			t.Fatal(name)
		}
	}
	for _, p := range []string{RuntimeDirectory, filepath.Dir(DumpPath), "/etc/ngfw/network-services/profiles"} {
		if e := os.MkdirAll(p, 0755); e != nil {
			t.Fatal(e)
		}
	}
	// Fixed file is installer-provisioned before the daemon opens it for write.
	if e := os.WriteFile(DumpPath, nil, 0600); e != nil {
		t.Fatal(e)
	}
	unit := "/etc/systemd/system/ngfw-keepalived.service"
	if e := os.WriteFile(unit, []byte("# namespace-only manifest fixture, not a unit\n"), 0644); e != nil {
		t.Fatal(e)
	}
	manifest := ex.InstalledProfileManifest{Schema: 1, ID: ex.KeepalivedProfileID, Version: "1:2.2.8-1build2", NativeVerified: true, Files: map[string]string{}}
	for _, p := range []string{"/usr/sbin/keepalived", unit, readiness.HelperPath} {
		raw, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		manifest.Files[p] = state.Digest(raw)
	}
	raw, _ := json.Marshal(manifest)
	if e := os.WriteFile(ex.KeepalivedProfileManifest, raw, 0600); e != nil {
		t.Fatal(e)
	}
	runner := runnerFunc(func(ctx context.Context, c ex.Command) (ex.Result, error) {
		if c.Tool != ex.Keepalived {
			return ex.NewRunner().Run(ctx, c)
		}
		if c.Phase != ex.Prepare && c.Phase != ex.Status {
			return ex.Result{}, fmt.Errorf("unexpected command phase")
		}
		cmd := exec.CommandContext(ctx, "/usr/sbin/keepalived", c.Args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		e := cmd.Run()
		r := ex.Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), HadStderr: stderr.Len() > 0}
		if e != nil && cmd.ProcessState != nil {
			r.ExitCode = cmd.ProcessState.ExitCode()
		}
		return r, e
	})
	log, e := os.OpenFile(filepath.Join(dir, "lifecycle-daemon.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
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
	gate := FileReadinessGate{Clock: clock, BootID: readiness.BootID}
	b, e := NewKeepalivedBackend(Options{Runner: runner, Services: service, Artifacts: artifacts, Clock: clock, Publisher: FilePublication{}, Runtime: runtime, Kernel: kernel, Installed: ex.KeepalivedInstalledProfile{}, Journal: &state.Journal{Path: filepath.Join(dir, "activation.json")}, Guard: &testFence{}, Readiness: gate, Profile: ex.KeepalivedProfileID})
	if e != nil {
		t.Fatal(e)
	}
	_, e = b.Status(ctx)
	check("disabled_constructor_and_status_no_daemon", e == nil && !service.running.Load())
	previous, e := b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	check("prepare_no_daemon_or_vip", !service.running.Load())
	_, e = b.Apply(ctx, p)
	check("apply_without_wal_rejected", e != nil)
	old := fixture()
	old.NetworkServices = nil
	h := &harness{b: b, clock: &testClock{boot: 1}}
	h.wal(t, old, c, previous, p)
	boot, e := readiness.BootID()
	if e != nil {
		t.Fatal(e)
	}
	file := state.RuntimeFile{Path: readiness.Path, GroupID: 60001}
	var readyMu sync.Mutex
	var generation ns.Generation = 2
	ready := false
	writeReady := func() error {
		r := readiness.ReadyRecord{Schema: 1, BootID: boot, Generation: generation, WrittenAt: clock.Now().UTC(), MonotonicNS: clock.BoottimeNS(), Ready: ready, Dependencies: map[string]bool{"ENGINE": ready, "M1": ready}}
		raw, _ := json.Marshal(r)
		return file.Publish(raw)
	}
	setReady := func(g ns.Generation, value bool) {
		t.Helper()
		readyMu.Lock()
		defer readyMu.Unlock()
		generation, ready = g, value
		if e := writeReady(); e != nil {
			t.Fatal(e)
		}
	}
	setReady(2, false)
	check("wrong_unready_generation_rejected", gate.VerifyUnready(ctx, 3) != nil)
	heartbeat, cancelHeartbeat := context.WithCancel(ctx)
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
				readyMu.Lock()
				_ = writeReady()
				readyMu.Unlock()
			}
		}
	}()
	defer func() { cancelHeartbeat(); wg.Wait() }()
	if _, e = b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = b.Verify(ctx, p); e != nil {
		t.Fatal(e)
	}
	s, e := b.Status(ctx)
	check("unready_fault_installed_not_operational", e == nil && s.Subsystem.Applied && !s.Subsystem.Operational && s.Groups[0].State == "FAULT")
	waitRole := func(name, role string) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for {
			status, e := b.Status(ctx)
			if e == nil && len(status.Groups) == 1 && status.Groups[0].State == role {
				raw, _ := json.MarshalIndent(status, "", "  ")
				_ = os.WriteFile(filepath.Join(dir, name+".json"), raw, 0600)
				check(name, true)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v %v", name, status, e)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	setReady(2, true)
	waitRole("generation2_master_kernel_vip", "MASTER")
	source := PIDFDSource{Runner: runner, Services: service}
	process, e := source.Open(ctx, service.cmd.Process.Pid)
	if e != nil {
		t.Fatal(e)
	}
	identity := process.Identity()
	_ = process.Close()
	check("pidfd_pins_real_daemon", identity.StartTicks > 0 && identity.PID == service.cmd.Process.Pid)
	_, e = source.Open(ctx, os.Getpid())
	check("foreign_unit_pid_rejected", e != nil)
	child := exec.CommandContext(ctx, "/usr/bin/setpriv", "--bounding-set=-all,+net_admin", "--inh-caps=-all,+net_admin", "--ambient-caps=-all,+net_admin", os.Args[0], "-test.run=^TestNativeKeepalivedCapabilityChild$", "-test.v")
	child.Env = append(os.Environ(), "NGFW_M5_HA_CAP_PID="+strconv.Itoa(service.cmd.Process.Pid))
	for _, kind := range []string{"net", "mnt"} {
		self, e := os.Readlink("/proc/self/ns/" + kind)
		if e != nil {
			t.Fatal(e)
		}
		host, e := os.Readlink("/proc/1/ns/" + kind)
		if e != nil {
			t.Fatal(e)
		}
		child.Env = append(child.Env, "NGFW_M5_CAP_"+strings.ToUpper(kind)+"_SELF="+self, "NGFW_M5_CAP_"+strings.ToUpper(kind)+"_HOST="+host)
	}
	output, childErr := child.CombinedOutput()
	_ = os.WriteFile(filepath.Join(dir, "capability-child.log"), output, 0600)
	if childErr != nil {
		t.Logf("capability child: %s", output)
	}
	check("pidfd_observation_with_only_net_admin", childErr == nil)
	oldSnapshot, e := b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	target := c
	target.NetworkServices = domain.CloneNetworkServices(c.NetworkServices)
	target.NetworkServices.HA.Groups[0].Addresses = []string{"10.10.0.11/24"}
	q, e := b.Prepare(ctx, target, 3)
	if e != nil {
		t.Fatal(e)
	}
	r := h.wal(t, c, target, oldSnapshot, q)
	setReady(3, false)
	service.ignoreReload = true
	if _, e = b.Apply(ctx, q); e != nil {
		t.Fatal(e)
	}
	short, finish := context.WithTimeout(ctx, 700*time.Millisecond)
	e = b.Verify(short, q)
	finish()
	check("ignored_hup_fails_generation_proof", e != nil)
	s, e = b.Status(ctx)
	check("partial_apply_fenced_unknown", e != nil && s.Subsystem.State == "UNKNOWN")
	r.Phase = "COMPENSATING"
	if e = b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	setReady(2, false)
	service.ignoreReload = false
	if e = b.Restore(ctx, oldSnapshot); e != nil {
		t.Fatal(e)
	}
	s, e = b.Status(ctx)
	check("restore_old_intent_without_forcing_master", e == nil && s.Subsystem.Applied && s.Groups[0].Generation == 2 && !s.Groups[0].VIPPresent)
	setReady(2, true)
	waitRole("restored_generation2_master", "MASTER")
	q, e = b.Prepare(ctx, target, 4)
	if e != nil {
		t.Fatal(e)
	}
	h.wal(t, c, target, oldSnapshot, q)
	setReady(4, false)
	pid := service.cmd.Process.Pid
	if _, e = b.Apply(ctx, q); e != nil {
		t.Fatal(e)
	}
	if e = b.Verify(ctx, q); e != nil {
		t.Fatal(e)
	}
	check("reload_same_parent_new_generation_verified", service.cmd.Process.Pid == pid)
	setReady(4, true)
	waitRole("generation4_master_replacement_vip", "MASTER")
	k, e := kernel.Observe(ctx)
	if e != nil {
		t.Fatal(e)
	}
	oldPresent, newPresent := false, false
	for _, a := range k.Addresses {
		oldPresent = oldPresent || a.Prefix == "10.10.0.10/24"
		newPresent = newPresent || a.Prefix == "10.10.0.11/24"
	}
	check("retired_vip_absent_replacement_present", !oldPresent && newPresent)
	current, e := b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	disabled := target
	disabled.NetworkServices = domain.CloneNetworkServices(target.NetworkServices)
	disabled.NetworkServices.HA.Enabled = false
	q, e = b.Prepare(ctx, disabled, 5)
	if e != nil {
		t.Fatal(e)
	}
	h.wal(t, target, disabled, current, q)
	setReady(5, false)
	if _, e = b.Apply(ctx, q); e != nil {
		t.Fatal(e)
	}
	if e = b.Verify(ctx, q); e != nil {
		t.Fatal(e)
	}
	k, e = kernel.Observe(ctx)
	if e != nil {
		t.Fatal(e)
	}
	ordinary, vip := false, false
	for _, a := range k.Addresses {
		ordinary = ordinary || a.Prefix == "10.10.0.1/24"
		vip = vip || a.Prefix == "10.10.0.10/24" || a.Prefix == "10.10.0.11/24"
	}
	check("disable_stops_daemon_withdraws_only_vip", !service.running.Load() && ordinary && !vip)
	check("normal_dump_root_private", func() bool { _, e := (ProtectedDump{}).Stamp(ctx); return e == nil }())
	if e = os.Chmod(DumpPath, 0644); e != nil {
		t.Fatal(e)
	}
	_, e = (ProtectedDump{}).Stamp(ctx)
	check("public_dump_rejected", e != nil)
	if e = os.Chmod(DumpPath, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(DumpPath, DumpPath+".saved"); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(DumpPath+".saved", DumpPath); e != nil {
		t.Fatal(e)
	}
	_, e = (ProtectedDump{}).Stamp(ctx)
	check("symlink_dump_rejected", e != nil)
	_ = os.Remove(DumpPath)
	_ = os.Rename(DumpPath+".saved", DumpPath)
}
