package engine

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/wan"
)

type ecmpSysctlFixture struct {
	values map[string]string
	check  func(string, string) error
}

func (s *ecmpSysctlFixture) Read(_ context.Context, key string) (string, error) {
	return s.values[key], nil
}

func (s *ecmpSysctlFixture) Write(_ context.Context, key, value string) error {
	if err := s.check(key, value); err != nil {
		return err
	}
	s.values[key] = value
	return nil
}

func TestECMPTransactionReplaceCompensateRebootAndDisable(t *testing.T) {
	ctx := context.Background()
	r := newActivationRig(t)
	n := configureTestWAN(r)
	n.WAN.Mode = "FRR_ECMP"
	n.Routing.BGP.MaxPaths = 2
	const hash = "net/ipv4/fib_multipath_hash_policy"
	const filter0 = "net/ipv4/conf/wan0/rp_filter"
	const filter1 = "net/ipv4/conf/wan1/rp_filter"
	original := map[string]string{hash: "0", filter0: "1", filter1: "0", "net/ipv4/conf/all/rp_filter": "1"}
	sysctl := &ecmpSysctlFixture{values: maps.Clone(original)}
	kernel := &wanKernelFixture{snapshot: resources.KernelSnapshot{Links: []resources.Link{
		{Index: 11, Name: "wan0", MAC: "02:01:02:03:04:05"}, {Index: 12, Name: "wan1", MAC: "02:01:02:03:04:06"},
	}}}
	boot := "12345678-1234-1234-1234-123456789abc"
	opts := wan.LeaseOptions{JournalPath: filepath.Join(filepath.Dir(r.deps.Journal.Path), "wan-lease.json"), Access: sysctl,
		Kernel: kernel, Clock: &r.clock, BootID: func() (string, error) { return boot, nil }}
	install := func() {
		t.Helper()
		lease, err := wan.NewSysctlLease(opts)
		if err != nil {
			t.Fatal(err)
		}
		observer, err := wan.NewObserver(wan.ObserverOptions{Kernel: kernel, Clock: &r.clock, VerifyECMP: lease.VerifyConfig})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(observer.Close)
		r.deps.ECMP, r.deps.WAN = lease, observer
		r.coordinator, err = NewNetworkServicesCoordinator(r.deps)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.coordinator.Recover(ctx, r.running, r.generation); err != nil {
			t.Fatal(err)
		}
	}
	var fail func(string, string) error
	writes := 0
	sysctl.check = func(key, value string) error {
		t.Helper()
		if _, ok, err := r.deps.Journal.Load(); err != nil || !ok {
			t.Fatalf("sysctl write without durable outer WAL: %v", err)
		}
		writes++
		if fail != nil {
			return fail(key, value)
		}
		return nil
	}
	install()
	commit := func(target domain.Config, g uint64) {
		t.Helper()
		baseline := maps.Clone(sysctl.values)
		if err := r.coordinator.Prepare(ctx, target, g); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(baseline, sysctl.values) {
			t.Fatal("Prepare mutated sysctls")
		}
		if err := r.coordinator.Apply(ctx, target, g); err != nil {
			t.Fatal(err)
		}
		r.running, r.generation = target, g
		if err := r.coordinator.Finalize(ctx, target, g); err != nil {
			t.Fatal(err)
		}
	}
	commit(r.target, 7)
	if sysctl.values[hash] != "1" || sysctl.values[filter0] != "2" || sysctl.values[filter1] != "2" {
		t.Fatal(sysctl.values)
	}
	beforeRenew := writes
	commit(r.target, 8)
	if writes != beforeRenew {
		t.Fatal("an unchanged lease rewrote live sysctls")
	}
	if err := r.deps.ECMP.VerifyConfig(ctx, r.target, 8); err != nil {
		t.Fatal(err)
	}
	fail = func(key, value string) error {
		if key == filter1 && value == "2" {
			fail = nil
			return errors.New("interrupted target acquisition")
		}
		return nil
	}
	moved := r.target
	moved.Interfaces = slices.Clone(moved.Interfaces)
	moved.Interfaces[0].MTU = 1450
	if err := r.coordinator.Prepare(ctx, moved, 9); err != nil {
		t.Fatal(err)
	}
	if err := r.coordinator.Apply(ctx, moved, 9); err == nil {
		t.Fatal("partial lease apply was accepted")
	}
	if err := r.deps.ECMP.VerifyConfig(ctx, r.target, 8); err != nil {
		t.Fatalf("old generation lease wasn't recovered: %v", err)
	}
	// A newer boot has different defaults and link indexes. No saved values
	// from the old boot may be written before acquiring a fresh lease.
	boot = "aaaaaaaa-1234-1234-1234-123456789abc"
	kernel.snapshot.Links[0].Index, kernel.snapshot.Links[1].Index = 21, 22
	newDefaults := map[string]string{hash: "3", filter0: "0", filter1: "1", "net/ipv4/conf/all/rp_filter": "2"}
	sysctl.values = maps.Clone(newDefaults)
	fail = func(key, value string) error {
		if (key == hash && value != "1") || (key != hash && value != "2") {
			t.Fatalf("restored an old-boot value: %s=%s", key, value)
		}
		return nil
	}
	install()
	fail = nil
	commit(r.old, 9)
	if !maps.Equal(sysctl.values, newDefaults) {
		t.Fatalf("disable didn't restore new-boot defaults: %v", sysctl.values)
	}
}
