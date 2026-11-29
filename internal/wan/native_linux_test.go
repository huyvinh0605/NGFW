//go:build linux

package wan

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	kernelobserver "github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/wan/health"
)

func nativeNamespace(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("NGFW_M5_WAN_NATIVE")
	if dir == "" {
		t.Skip("explicit isolated namespace lab only")
	}
	for _, kind := range []string{"net", "mnt"} {
		a, e := os.Readlink("/proc/self/ns/" + kind)
		b, be := os.Readlink("/proc/1/ns/" + kind)
		if e != nil || be != nil || a == b {
			t.Fatal("refusing host namespace", kind)
		}
	}
	return dir
}

func TestNativeWANUnprivilegedProbe(t *testing.T) {
	if os.Getenv("NGFW_M5_WAN_CHILD") != "1" {
		t.Skip("explicit no-capability subprocess only")
	}
	// The privileged parent has already checked isolation against PID 1. After
	// dropping privileges, procfs may deny reading PID 1's namespace symlinks.
	// Verify our own inherited namespace identity against the parent's evidence.
	for _, kind := range []string{"net", "mnt"} {
		actual, e := os.Readlink("/proc/self/ns/" + kind)
		if e != nil || actual != os.Getenv("NGFW_M5_WAN_NS_"+kind) || actual == "" {
			t.Fatal("namespace handoff", kind, e)
		}
	}
	if os.Geteuid() != 60001 {
		t.Fatal("expected unprivileged helper")
	}
	raw, e := os.ReadFile("/proc/self/status")
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"CapEff:", "CapBnd:", "CapPrm:", "CapAmb:"} {
		found := false
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, name) {
				found = true
				if strings.TrimSpace(strings.TrimPrefix(line, name)) != "0000000000000000" {
					t.Fatal(line)
				}
			}
		}
		if !found {
			t.Fatal(name)
		}
	}
	r := health.ProbeTCP(context.Background(), health.ProbeTarget{Address: netip.MustParseAddr("203.0.113.10"), Source: netip.MustParseAddr("192.0.2.2"), Interface: "uplinkA", Port: 18188, Timeout: time.Second})
	if r.State != "UP" {
		t.Fatal(r)
	}
}

type failAfterWrite struct {
	access SysctlAccess
	failed bool
}

func (f *failAfterWrite) Read(c context.Context, k string) (string, error) {
	return f.access.Read(c, k)
}
func (f *failAfterWrite) Write(c context.Context, k, v string) error {
	if e := f.access.Write(c, k, v); e != nil {
		return e
	}
	if !f.failed {
		f.failed = true
		return errors.New("injected loss after actual write")
	}
	return nil
}

// FRR records in this test are a typed fixture; Linux FIB, sysctls, sockets,
// source addresses, network namespaces and no-capability helper are real.
// Full FRR-driven dual-WAN appliance acceptance remains A10-A13.
func TestNativeWANLeaseAndObservation(t *testing.T) {
	dir := nativeNamespace(t)
	if os.Geteuid() != 0 {
		t.Fatal("root in private test namespace required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	checks := map[string]bool{}
	statuses := map[string]domain.WANStatus{}
	defer func() {
		raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "statuses": statuses, "routing_source": "typed FRR fixture; real Linux FIB"}, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "native-results.json"), raw, 0600)
	}()
	check := func(name string, ok bool) {
		t.Helper()
		checks[name] = ok
		if !ok {
			t.Fatal(name)
		}
		t.Log(name)
	}
	access := ProcSysctl{}
	read := func(key string) string {
		t.Helper()
		v, e := access.Read(ctx, key)
		if e != nil {
			t.Fatal(key, e)
		}
		return v
	}
	write := func(key, value string) {
		t.Helper()
		if e := access.Write(ctx, key, value); e != nil {
			t.Fatal(e)
		}
	}
	runner := ex.NewRunner()
	ip := func(args ...string) {
		t.Helper()
		r, e := runner.Run(ctx, ex.Command{Tool: ex.IP, Phase: ex.Apply, Args: args})
		if e != nil || r.ExitCode != 0 {
			t.Fatal(args, e, string(r.Stderr))
		}
	}
	observer := kernelobserver.IPObserver{Runner: runner}
	boot := func() (string, error) {
		raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
		return strings.TrimSpace(string(raw)), e
	}
	opts := LeaseOptions{JournalPath: filepath.Join(dir, "lease", "active.json"), Access: access, Kernel: observer, BootID: boot}
	l, e := NewSysctlLease(opts)
	if e != nil {
		t.Fatal(e)
	}
	c := wanFixture()
	originalHash, originalA, originalB := read(hashKey), read(filterKey("uplinkA")), read(filterKey("uplinkB"))
	mgmt, global := read(filterKey("mgmt0")), read(allFilterKey)
	r, e := l.Prepare(ctx, c, 7)
	if e != nil {
		t.Fatal(e)
	}
	_, statErr := os.Stat(opts.JournalPath)
	check("prepare_has_no_journal_or_sysctl_mutation", errors.Is(statErr, os.ErrNotExist) && read(hashKey) == originalHash && read(filterKey("uplinkA")) == originalA)
	if e := l.Apply(ctx, r); e != nil {
		t.Fatal(e)
	}
	check("real_ecmp_hash_and_data_interface_filters", read(hashKey) == "1" && read(filterKey("uplinkA")) == "2" && read(filterKey("uplinkB")) == "2")
	check("global_and_management_filters_preserved", read(allFilterKey) == global && read(filterKey("mgmt0")) == mgmt)
	if e := l.Apply(ctx, r); e != nil {
		t.Fatal(e)
	}
	check("active_lease_apply_idempotent", true)
	for _, target := range []health.ProbeTarget{
		{Address: netip.MustParseAddr("203.0.113.10"), Source: netip.MustParseAddr("192.0.2.2"), Interface: "uplinkA", Port: 18188, Timeout: time.Second},
		{Address: netip.MustParseAddr("203.0.113.10"), Source: netip.MustParseAddr("198.51.100.2"), Interface: "uplinkB", Port: 18188, Timeout: time.Second},
	} {
		result := health.ProbeTCP(ctx, target)
		check("real_source_device_probe_"+target.Interface, result.State == "UP")
	}
	child := exec.CommandContext(ctx, "/usr/bin/setpriv", "--reuid=60001", "--regid=60001", "--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", os.Args[0], "-test.run=^TestNativeWANUnprivilegedProbe$", "-test.v")
	child.Env = append(os.Environ(), "NGFW_M5_WAN_CHILD=1")
	for _, kind := range []string{"net", "mnt"} {
		identity, e := os.Readlink("/proc/self/ns/" + kind)
		if e != nil {
			t.Fatal(e)
		}
		child.Env = append(child.Env, "NGFW_M5_WAN_NS_"+kind+"="+identity)
	}
	output, e := child.CombinedOutput()
	_ = os.WriteFile(filepath.Join(dir, "unprivileged.log"), output, 0600)
	check("initial_device_bind_with_zero_capabilities", e == nil)
	clock := newClock()
	generation := ns.Generation(7)
	routing := routingFunc(func(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error) {
		return routingFixture(c, generation, clock), nil
	})
	o, e := NewObserver(ObserverOptions{Kernel: observer, Routing: routing, Clock: clock, VerifyECMP: func(c context.Context, _ domain.Config, _ ns.Generation) error { return l.Verify(c, r) }})
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	if e := o.Configure(c, generation); e != nil {
		t.Fatal(e)
	}
	s, e := o.Observe(ctx, *c.NetworkServices.WAN)
	if e != nil {
		t.Fatal(e)
	}
	statuses["ecmp"] = s
	check("both_paths_selected_from_real_kernel", s.Subsystem.Operational && s.Paths[0].Selected && s.Paths[1].Selected && s.Paths[0].ProbeState == "DISABLED")
	c.NetworkServices.WAN.HealthChecks = []domain.WANHealthCheck{{PathID: "pathA", Address: "203.0.113.10", Port: 18189, Rise: 1, Fall: 1}}
	generation = 8
	if e := o.Configure(c, generation); e != nil {
		t.Fatal(e)
	}
	s, e = o.Observe(ctx, *c.NetworkServices.WAN)
	if e != nil {
		t.Fatal(e)
	}
	statuses["closed_probe_port"] = s
	check("failed_probe_does_not_withdraw_selected_routes", s.Paths[0].ProbeState == "DOWN" && s.Paths[0].Selected && s.Paths[1].Selected && s.Subsystem.Operational)
	ip("-4", "route", "replace", "203.0.113.0/24", "via", "192.0.2.1", "dev", "uplinkA", "proto", "186")
	s, e = o.Observe(ctx, *c.NetworkServices.WAN)
	if e != nil {
		t.Fatal(e)
	}
	statuses["single_path"] = s
	check("observes_single_path_fib_without_selecting_it", s.Paths[0].Selected && !s.Paths[1].Selected && s.Paths[1].SelectionKnown)
	ip("-4", "route", "del", "203.0.113.0/24")
	s, e = o.Observe(ctx, *c.NetworkServices.WAN)
	if e != nil {
		t.Fatal(e)
	}
	statuses["no_route"] = s
	check("no_route_is_known_not_selected", !s.Subsystem.Operational && !s.Paths[0].Selected && s.Paths[0].SelectionKnown)
	write(filterKey("uplinkB"), "1")
	e = l.Restore(ctx, r)
	check("foreign_filter_drift_fenced_before_restore", e != nil && read(hashKey) == "1" && read(filterKey("uplinkA")) == "2" && read(filterKey("uplinkB")) == "1")
	write(filterKey("uplinkB"), "2")
	if e := l.Restore(ctx, r); e != nil {
		t.Fatal(e)
	}
	check("restores_exact_original_values", read(hashKey) == originalHash && read(filterKey("uplinkA")) == originalA && read(filterKey("uplinkB")) == originalB)
	opts.Access = &failAfterWrite{access: access}
	l, e = NewSysctlLease(opts)
	if e != nil {
		t.Fatal(e)
	}
	r, e = l.Prepare(ctx, c, 9)
	if e != nil {
		t.Fatal(e)
	}
	if e := l.Apply(ctx, r); e == nil {
		t.Fatal("expected injected partial apply")
	}
	check("failure_after_real_write_retains_recovery_wal", read(hashKey) == "1")
	opts.Access = access
	restarted, e := NewSysctlLease(opts)
	if e != nil {
		t.Fatal(e)
	}
	if e := restarted.Recover(ctx); e != nil {
		t.Fatal(e)
	}
	check("new_adapter_recovers_partial_real_write", read(hashKey) == originalHash && read(filterKey("uplinkA")) == originalA && read(filterKey("uplinkB")) == originalB)
	check("protected_filters_still_preserved", read(allFilterKey) == global && read(filterKey("mgmt0")) == mgmt)
}
