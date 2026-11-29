//go:build linux

package ownership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	kernelobserver "github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type nativeM1 struct {
	runner   ex.Runner
	failOnce bool
}

func (r *nativeM1) Run(ctx context.Context, args ...string) ([]byte, error) {
	if r.failOnce && slices.Contains(args, "192.0.2.9") && slices.Contains(args, "replace") {
		r.failOnce = false
		return nil, errors.New("injected failure after old route deletion")
	}
	got, e := r.runner.Run(ctx, ex.Command{Tool: ex.IP, Phase: ex.Apply, Args: args})
	if e != nil && (bytes.Contains(got.Stderr, []byte("No such process")) || bytes.Contains(got.Stderr, []byte("Cannot find device"))) {
		return got.Stdout, dataplane.ErrIPObjectNotFound
	}
	return got.Stdout, e
}

// This exercises the real M1 reconciler, bounded runner, observer, planner,
// private accepted manifest and WAL. No service-manager or FRR is emulated here;
// daemon reservation itself is covered by the separate FRR namespace lab.
func TestNativeOwnershipWithinIsolatedNamespace(t *testing.T) {
	if os.Getenv("NGFW_M5_OWNERSHIP_NATIVE") != "1" {
		t.Skip("explicit isolated namespace lab only")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e1 := os.Readlink("/proc/self/ns/" + kind)
		host, e2 := os.Readlink("/proc/1/ns/" + kind)
		if e1 != nil || e2 != nil || self == host {
			t.Fatal("refusing native mutation in the host namespace", kind)
		}
	}
	if os.Geteuid() != 0 {
		t.Fatal("namespace lab needs root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	runner := ex.NewRunner()
	ip := func(args ...string) {
		t.Helper()
		if _, e := runner.Run(ctx, ex.Command{Tool: ex.IP, Phase: ex.Apply, Args: args}); e != nil {
			t.Fatal(args, e, errors.Unwrap(e))
		}
	}
	ip("link", "set", "dev", "lo", "up")
	for _, name := range []string{"eth0", "mgmt0"} {
		ip("link", "add", "name", name, "type", "dummy")
		ip("link", "set", "dev", name, "up")
	}
	ip("-4", "address", "add", "192.0.2.2/24", "dev", "eth0")
	ip("-4", "address", "add", "192.168.100.1/24", "dev", "mgmt0")
	ip("-4", "route", "add", "198.18.0.0/24", "via", "192.0.2.1", "dev", "eth0", "proto", "4")
	ip("-4", "route", "add", "198.19.0.0/24", "via", "192.0.2.1", "dev", "eth0", "proto", "99")
	r := newOwnershipRig(t)
	r.planner.options.Observer = kernelobserver.IPObserver{Runner: runner}
	network := dataplane.NewNetworkReconciler(&nativeM1{runner: runner})
	network.Ownership = r.planner
	checks := map[string]bool{}
	snapshots := map[string]resources.KernelSnapshot{}
	defer func() {
		if path := os.Getenv("NGFW_M5_OWNERSHIP_OUTPUT"); path != "" {
			raw, _ := json.MarshalIndent(map[string]any{"checks": checks, "snapshots": snapshots, "passed": !t.Failed()}, "", "  ")
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Error(e)
			}
		}
	}()
	check := func(name string, e error) {
		t.Helper()
		checks[name] = e == nil
		if e != nil {
			t.Fatal(name, e)
		}
		t.Log(name)
	}
	snapshot := func(label string) resources.KernelSnapshot {
		t.Helper()
		s, e := r.planner.options.Observer.Observe(ctx)
		if e != nil {
			for _, family := range []string{"-4", "-6"} {
				raw, _ := runner.Run(ctx, ex.Command{Tool: ex.IP, Phase: ex.Snapshot, Args: []string{family, "-N", "-json", "route", "show", "table", "all"}})
				t.Log(family, string(raw.Stdout))
			}
		}
		check("observe_"+label, e)
		snapshots[label] = s
		return s
	}
	before := snapshot("before")
	foreign := func(s resources.KernelSnapshot) resources.Route {
		for _, v := range s.Routes {
			if v.Key.Prefix == "198.19.0.0/24" {
				return v
			}
		}
		return resources.Route{}
	}
	p, e := r.planner.Plan(ctx, r.old, r.target, 7)
	check("first_enable_proof", e)
	after, _, _, e := dataplane.PrepareNetworkServicesActivation(r.target, 7, dataplane.M2CompileOptions{Epoch: 6})
	check("target_snapshot", e)
	record := state.ActivationRecord{Schema: 1, Phase: "RESERVED", PreviousGeneration: 6, TargetGeneration: 7, PreviousConfig: r.old, TargetConfig: r.target, PreviousDataplane: r.current, TargetDataplane: after, Ownership: p, WrittenAt: time.Now().UTC()}
	wal := &state.Journal{Path: filepath.Join(filepath.Dir(r.planner.options.Accepted.Path), "activation.json")}
	check("durable_wal_before_m1", wal.Save(record))
	check("enter_enable", r.planner.Enter(ctx, p, false))
	check("m1_adopts_protocol_200", network.Reconcile(ctx, r.old, r.target))
	check("verify_enabled_routes", r.planner.Verify(ctx, p.Target))
	snapshot("enabled")
	check("enter_compensation", r.planner.Enter(ctx, p, true))
	check("m1_compensates_original_protocol_4", network.Restore(ctx, r.target, r.old))
	check("verify_original_route_identity", r.planner.Verify(ctx, p.Previous))
	snapshot("compensated")
	check("enable_again", r.planner.Enter(ctx, p, false))
	check("m1_enable_again", network.Reconcile(ctx, r.old, r.target))
	record.Phase = "FINALIZED"
	check("publish_accepted_manifest", r.planner.options.Accepted.Save(record))
	r.current = after
	r.old = r.target
	r.target.Routes = slices.Clone(r.old.Routes)
	r.target.Routes[0].Gateway = "192.0.2.9"
	r.target.Routes[0].Metric = 7
	p, e = r.planner.Plan(ctx, r.old, r.target, 8)
	check("replacement_manifest_proof", e)
	check("enter_replacement", r.planner.Enter(ctx, p, false))
	network.Runner = &nativeM1{runner: runner, failOnce: true}
	if e = network.Reconcile(ctx, r.old, r.target); e == nil {
		t.Fatal("fault was not injected")
	}
	check("m1_failure_restores_exact_previous_route", r.planner.Verify(ctx, p.Previous))
	network.Runner = &nativeM1{runner: runner}
	check("m1_replaces_gateway_and_metric", network.Reconcile(ctx, r.old, r.target))
	check("verify_changed_route", r.planner.Verify(ctx, p.Target))
	snapshot("replacement")
	// Simulate loss of all in-memory proof. Recovery uses the private WAL plan,
	// not protocol 200 or a new Candidate as authority.
	changedSnapshot, _, _, e := dataplane.PrepareNetworkServicesActivation(r.target, 8, dataplane.M2CompileOptions{Epoch: 7})
	check("replacement_snapshot", e)
	record = state.ActivationRecord{Schema: 1, Phase: "LEGACY_APPLIED", PreviousGeneration: 7, TargetGeneration: 8, PreviousConfig: r.old, TargetConfig: r.target, PreviousDataplane: r.current, TargetDataplane: changedSnapshot, Ownership: p, WrittenAt: time.Now().UTC()}
	check("replacement_wal", wal.Save(record))
	loaded, exists, e := wal.Load()
	check("reload_wal", e)
	if !exists {
		t.Fatal("WAL disappeared")
	}
	fresh, e := NewPlanner(r.planner.options)
	check("fresh_planner", e)
	r.planner = fresh
	network.Ownership = fresh
	check("enter_wal_recovery", fresh.Enter(ctx, loaded.Ownership, true))
	check("m1_recovers_from_wal", network.Restore(ctx, r.target, r.old))
	check("verify_wal_recovery", fresh.Verify(ctx, p.Previous))
	// A new foreign route after preparation must fail before an M1 command.
	r.target.Routes = slices.Clone(r.old.Routes)
	r.target.Routes = append(r.target.Routes, r.old.Routes[0])
	r.target.Routes[1].ID = "r2"
	r.target.Routes[1].DestinationCIDR = "203.0.113.0/24"
	p, e = fresh.Plan(ctx, r.old, r.target, 8)
	check("late_collision_prepared", e)
	check("late_collision_enter", fresh.Enter(ctx, p, false))
	ip("-4", "route", "add", "203.0.113.0/24", "via", "192.0.2.1", "dev", "eth0", "proto", "99")
	if e = network.Reconcile(ctx, r.old, r.target); e == nil {
		t.Fatal("late foreign collision was overwritten")
	}
	checks["late_foreign_collision_rejected"] = true
	ip("-4", "route", "del", "203.0.113.0/24", "via", "192.0.2.1", "dev", "eth0", "proto", "99")
	r.target = r.old
	r.target.NetworkServices = nil
	p, e = fresh.Plan(ctx, r.old, r.target, 8)
	check("disable_prepared", e)
	check("disable_enter", fresh.Enter(ctx, p, false))
	check("m1_disables_to_protocol_3", network.Reconcile(ctx, r.old, r.target))
	snapshot("before_disable_verify")
	check("verify_disabled", fresh.Verify(ctx, p.Target))
	check("retire_disabled_hook", fresh.Complete(ctx, p, false))
	final := snapshot("disabled")
	if !reflect.DeepEqual(foreign(before), foreign(final)) {
		t.Fatal("foreign route changed")
	}
	checks["foreign_route_preserved"] = true
	for _, v := range final.Routes {
		if v.Protocol == 200 {
			t.Fatal("protocol-200 route leaked after disable")
		}
	}
	checks["no_protocol_200_after_disable"] = true
}
