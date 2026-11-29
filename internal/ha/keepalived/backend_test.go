package keepalived

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type testClock struct{ boot int64 }

func (c *testClock) Now() time.Time    { return time.Date(2026, 11, 18, 1, 0, 0, 0, time.UTC) }
func (c *testClock) BoottimeNS() int64 { return c.boot }

type testKernel struct{ snapshot resources.KernelSnapshot }

func (k *testKernel) Observe(context.Context) (resources.KernelSnapshot, error) {
	return k.snapshot, nil
}

type testPublication struct {
	current []byte
	writes  int
	fail    bool
}

func (p *testPublication) Publish(raw []byte) error {
	p.writes++
	p.current = bytes.Clone(raw)
	if p.fail {
		return errors.New("publication failed")
	}
	return nil
}
func (p *testPublication) Verify(raw []byte) error {
	if !bytes.Equal(p.current, raw) {
		return errors.New("drift")
	}
	return nil
}

type testFence struct {
	bad        bool
	generation ns.Generation
	calls      int
}

func (f *testFence) VerifyClosed(context.Context, ns.Prepared) error {
	f.calls++
	if f.bad {
		return errors.New("admission open")
	}
	return nil
}
func (f *testFence) VerifyUnready(_ context.Context, g ns.Generation) error {
	f.calls++
	if f.bad || f.generation != 0 && f.generation != g {
		return errors.New("readiness true or wrong generation")
	}
	return nil
}

type testRuntime struct {
	clock      ns.Clock
	kernel     *testKernel
	generation ns.Generation
	state      VRRPState
	err        error
	transient  int
}

func (r *testRuntime) Observe(_ context.Context, c domain.Config, _ ns.Generation) (Observation, error) {
	o := validObservation(c, r.generation, r.state, r.clock)
	o.Kernel = r.kernel.snapshot
	if r.transient > 0 {
		r.transient--
		return o, haError("VERIFY", "M5_VIP_STATE_MISMATCH")
	}
	return o, r.err
}
func validObservation(c domain.Config, g ns.Generation, role VRRPState, clock ns.Clock) Observation {
	o := Observation{Identity: ProcessIdentity{PID: 100, StartTicks: 50}, RequestedNS: clock.BoottimeNS(), CapturedNS: clock.BoottimeNS(), ObservedAt: clock.Now()}
	for _, i := range c.Interfaces {
		o.Kernel.Links = append(o.Kernel.Links, resources.Link{Index: len(o.Kernel.Links) + 1, Name: i.SystemName})
	}
	for _, group := range c.NetworkServices.HA.Groups {
		device, index := "", 0
		for j, i := range c.Interfaces {
			if i.ID == group.InterfaceID {
				device, index = i.SystemName, j+1
			}
		}
		priority := group.Priority
		if priority == 0 {
			priority = 100
		}
		o.Instances = append(o.Instances, InstanceState{Name: instanceName(group.ID), ID: group.ID, Interface: device, State: role, WantState: role, VRID: group.VRID, BasePriority: priority, EffectivePriority: priority, Version: 3, VIPSet: role == StateMaster, VIPs: append([]string{}, group.Addresses...), TrackScripts: []string{expectedScript(group, g)}})
		if role == StateMaster {
			for _, vip := range group.Addresses {
				o.Kernel.Addresses = append(o.Kernel.Addresses, resources.Address{IfIndex: index, Prefix: vip})
			}
		}
	}
	return o
}

type testServices struct {
	state         ex.ServiceState
	calls         int
	fail, ignored bool
	pub           *testPublication
	runtime       *testRuntime
}

func (s *testServices) Inspect(_ context.Context, id ex.ServiceID) (ex.ServiceState, error) {
	if id != ex.KeepalivedService {
		panic("foreign unit")
	}
	return s.state, nil
}
func (s *testServices) Ensure(_ context.Context, id ex.ServiceID, action ex.ServiceAction) error {
	if id != ex.KeepalivedService {
		panic("foreign unit")
	}
	s.calls++
	if s.fail {
		return errors.New("service failure")
	}
	if s.ignored {
		return nil
	}
	s.state.Active, s.state.PID = action != ex.Stop, 0
	if s.state.Active {
		s.state.PID = 100 // parent PID deliberately stays unchanged on reload
		m := regexp.MustCompile(`-generation ([0-9]+)`).FindSubmatch(s.pub.current)
		if len(m) != 2 {
			return errors.New("no generation")
		}
		g, _ := strconv.ParseUint(string(m[1]), 10, 64)
		s.runtime.generation = ns.Generation(g)
	}
	return nil
}

type harness struct {
	b                         *Backend
	clock                     *testClock
	kernel                    *testKernel
	pub                       *testPublication
	services                  *testServices
	runtime                   *testRuntime
	guard, readiness          *testFence
	profileCalls, nativeCalls int
	badProfile                bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	a, e := state.NewArtifactStore(filepath.Join(dir, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	h := &harness{clock: &testClock{boot: 1}, kernel: &testKernel{snapshot: resources.KernelSnapshot{Links: []resources.Link{{Index: 1, Name: "eth1"}}}}, pub: &testPublication{}, guard: &testFence{}, readiness: &testFence{}}
	h.runtime = &testRuntime{clock: h.clock, kernel: h.kernel, state: StateFault}
	h.services = &testServices{state: ex.ServiceState{Loaded: true}, pub: h.pub, runtime: h.runtime}
	r := runnerFunc(func(_ context.Context, c ex.Command) (ex.Result, error) {
		h.nativeCalls++
		if c.Tool != ex.Keepalived || c.Phase != ex.Prepare || len(c.Args) != 4 || c.Args[0] != "--config-test" {
			t.Fatalf("unexpected command: %+v", c)
		}
		return ex.Result{}, nil
	})
	p := profileFunc(func(context.Context) error {
		h.profileCalls++
		if h.badProfile {
			return errors.New("profile drift")
		}
		return nil
	})
	h.b, e = NewKeepalivedBackend(Options{Runner: r, Services: h.services, Artifacts: a, Clock: h.clock, Publisher: h.pub, Runtime: h.runtime, Kernel: h.kernel, Installed: p, Journal: &state.Journal{Path: filepath.Join(dir, "wal.json")}, Guard: h.guard, Readiness: h.readiness, Profile: ex.KeepalivedProfileID})
	if e != nil {
		t.Fatal(e)
	}
	if h.profileCalls != 0 || h.nativeCalls != 0 || h.pub.writes != 0 || h.services.calls != 0 {
		t.Fatal("constructor performed IO")
	}
	return h
}
func (h *harness) wal(t *testing.T, old, target domain.Config, previous ns.Snapshot, p ns.Prepared) state.ActivationRecord {
	t.Helper()
	pg := uint64(previous.Generation)
	if pg == 0 {
		pg = 1
	}
	before, _, _, e := dataplane.PrepareNetworkServicesActivation(old, pg, dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	after, _, _, e := dataplane.PrepareNetworkServicesActivation(target, uint64(p.Generation), dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	guard := ns.Prepared{Subsystem: "guard", Generation: p.Generation, Digest: state.Digest([]byte("closed"))}
	r := state.ActivationRecord{Schema: 1, Phase: "LEGACY_APPLIED", PreviousGeneration: pg, TargetGeneration: uint64(p.Generation), PreviousConfig: old, TargetConfig: target, PreviousDataplane: before, TargetDataplane: after, Previous: []ns.Snapshot{previous}, Prepared: []ns.Prepared{p}, GuardPrevious: ns.Snapshot{Subsystem: "guard", Digest: state.Digest(nil)}, GuardClosed: guard, GuardTarget: guard, WrittenAt: h.clock.Now()}
	r.Ownership = ns.OwnershipPlan{Schema: 1, PreviousGeneration: pg, TargetGeneration: uint64(p.Generation), PreviousDigest: ns.ConfigDigest(old), TargetDigest: ns.ConfigDigest(target), PreviousManaged: domain.UsesNetworkServices(old), TargetManaged: domain.UsesNetworkServices(target)}
	if e := h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	return r
}
func (h *harness) stage(t *testing.T) (domain.Config, ns.Snapshot, ns.Prepared, state.ActivationRecord) {
	t.Helper()
	previous, e := h.b.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := h.b.Prepare(context.Background(), c, 2)
	if e != nil {
		t.Fatal(e)
	}
	old := fixture()
	old.NetworkServices = nil
	r := h.wal(t, old, c, previous, p)
	return c, previous, p, r
}
func (h *harness) start(t *testing.T) domain.Config {
	c, _, p, _ := h.stage(t)
	if _, e := h.b.Apply(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	if e := h.b.Verify(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	return c
}

func TestBackendRequiresWALGuardAndUnreadyBeforePublication(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	s, e := h.b.Status(ctx)
	if e != nil || s.Subsystem.State != "DISABLED" || h.profileCalls != 0 {
		t.Fatal(s, e)
	}
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := h.b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.b.Apply(ctx, p); e == nil {
		t.Fatal("missing WAL accepted")
	}
	old := fixture()
	old.NetworkServices = nil
	r := h.wal(t, old, c, previous, p)
	for _, bad := range []string{"guard", "readiness", "phase", "digest", "expired", "forged"} {
		t.Run(bad, func(t *testing.T) {
			h.guard.bad = bad == "guard"
			h.readiness.bad = bad == "readiness"
			r.Phase = "LEGACY_APPLIED"
			if bad == "phase" {
				r.Phase = "PREPARED"
			}
			if e := h.b.opts.Journal.Save(r); e != nil {
				t.Fatal(e)
			}
			q := p
			q.Artifacts = append([]ns.ArtifactRef{}, p.Artifacts...)
			if bad == "digest" {
				q.Digest = state.Digest(nil)
			}
			if bad == "forged" {
				q.Artifacts[0].Size++
			}
			if bad == "expired" {
				h.clock.boot += int64(6 * time.Minute)
			}
			if _, e := h.b.Apply(ctx, q); e == nil {
				t.Fatal("unproven activation accepted")
			}
			if h.pub.writes != 0 || h.services.calls != 0 {
				t.Fatal("failed provenance mutated daemon")
			}
			if bad == "expired" {
				h.clock.boot = 1
			}
		})
	}
	h.guard.bad = false
	h.readiness.bad = false
	r.Phase = "LEGACY_APPLIED"
	_ = h.b.opts.Journal.Save(r)
	c.NetworkServices.HA.Groups[0].Addresses[0] = "10.10.0.99/24"
	if _, e = h.b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = h.b.Verify(ctx, p); e != nil {
		t.Fatal(e)
	}
	s, e = h.b.Status(ctx)
	if e != nil || !s.Subsystem.Applied || s.Subsystem.Operational || s.Groups[0].State != "FAULT" || s.Groups[0].Addresses[0] != "10.10.0.10/24" {
		t.Fatal("FAULT or sealed intent lost", s, e)
	}
}

func TestPublishedKeepalivedRecoveryRequiresTargetReadinessFence(t *testing.T) {
	h := newHarness(t)
	_, _, p, record := h.stage(t)
	ctx := context.Background()
	record.Phase = "PUBLISHED"
	if err := h.b.opts.Journal.Save(record); err != nil {
		t.Fatal(err)
	}
	target := ns.Snapshot{Subsystem: "ha", Digest: p.Digest, Artifacts: p.Artifacts, Generation: p.Generation, WasEnabled: true}
	h.readiness.bad = true
	if err := h.b.Restore(ctx, target); err == nil || h.pub.writes != 0 {
		t.Fatal("recovery bypassed the readiness fence", err)
	}
	h.readiness.bad = false
	if err := h.b.Quiesce(ctx, p.Generation); err != nil {
		t.Fatal(err)
	}
	if err := h.b.Restore(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := h.b.VerifyActive(ctx, target); err != nil {
		t.Fatal(err)
	}
}

func TestBackendReloadRequiresNativeGenerationAndRestoresAfterFailure(t *testing.T) {
	h := newHarness(t)
	c := h.start(t)
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	p, e := h.b.Prepare(ctx, c, 3)
	if e != nil {
		t.Fatal(e)
	}
	r := h.wal(t, c, c, previous, p)
	h.services.ignored = true
	h.runtime.transient = 1 // JSON/kernel transition must converge before apply
	if _, e = h.b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	deadline, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if e = h.b.Verify(deadline, p); e == nil {
		t.Fatal("ignored reload accepted new generation")
	}
	if s, e := h.b.Status(ctx); e == nil || s.Subsystem.State != "UNKNOWN" {
		t.Fatal("failed activation reported healthy", s, e)
	}
	if s, e := h.b.Snapshot(ctx); e == nil || s.Digest != "" {
		t.Fatal("uncertain activation snapshotted")
	}
	r.Phase = "COMPENSATING"
	if e = h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	h.services.ignored = false
	h.readiness.generation = 2
	if e = h.b.Restore(ctx, previous); e != nil {
		t.Fatal(e)
	}
	s, e := h.b.Status(ctx)
	if e != nil || s.Groups[0].Generation != 2 || !s.Subsystem.Applied {
		t.Fatal(s, e)
	}
	// A fresh backend can adopt only the persisted verified manifest.
	newBackend, e := NewKeepalivedBackend(h.b.opts)
	if e != nil {
		t.Fatal(e)
	}
	adopted, e := newBackend.Snapshot(ctx)
	if e != nil || !reflect.DeepEqual(adopted, previous) {
		t.Fatal(adopted, e)
	}
}

func TestBackendFencesPartialPublicationAndUnmanagedDaemon(t *testing.T) {
	for _, failure := range []string{"publication", "service"} {
		t.Run(failure, func(t *testing.T) {
			h := newHarness(t)
			_, previous, p, r := h.stage(t)
			h.pub.fail = failure == "publication"
			h.services.fail = failure == "service"
			if _, e := h.b.Apply(context.Background(), p); e == nil || !h.b.uncertain {
				t.Fatal("partial apply not fenced", e)
			}
			r.Phase = "COMPENSATING"
			_ = h.b.opts.Journal.Save(r)
			h.pub.fail = false
			h.services.fail = false
			if e := h.b.Restore(context.Background(), previous); e != nil {
				t.Fatal(e)
			}
			if h.services.state.Active || h.b.uncertain {
				t.Fatal("absent restore leaked daemon")
			}
		})
	}
	h := newHarness(t)
	h.services.state.Active = true
	h.services.state.PID = 100
	if _, e := h.b.Snapshot(context.Background()); e == nil {
		t.Fatal("unmanaged daemon adopted")
	}
}

func TestBackendRejectsForeignVIPAndDoesNotDeleteAddresses(t *testing.T) {
	h := newHarness(t)
	h.kernel.snapshot.Addresses = []resources.Address{{IfIndex: 1, Prefix: "10.10.0.10/24"}}
	if _, e := h.b.Prepare(context.Background(), fixture(), 2); e == nil {
		t.Fatal("foreign VIP reserved")
	}
	if h.pub.writes != 0 || h.services.calls != 0 {
		t.Fatal("prepare mutated runtime")
	}
	h.kernel.snapshot.Addresses = nil
	c := h.start(t)
	previous, _ := h.b.Snapshot(context.Background())
	target := c
	target.NetworkServices = domain.CloneNetworkServices(c.NetworkServices)
	target.NetworkServices.HA.Enabled = false
	p, e := h.b.Prepare(context.Background(), target, 3)
	if e != nil {
		t.Fatal(e)
	}
	h.wal(t, c, target, previous, p)
	if _, e = h.b.Apply(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	// A leftover VIP must fail verification even though systemd says stopped.
	h.kernel.snapshot.Addresses = []resources.Address{{IfIndex: 1, Prefix: "10.10.0.10/24"}}
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
	defer cancel()
	if e = h.b.Verify(ctx, p); e == nil {
		t.Fatal("stopped service with retained VIP accepted")
	}
	h.kernel.snapshot.Addresses = nil
	if e = h.b.Verify(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	status, e := h.b.Status(context.Background())
	if e != nil || status.Subsystem.State != "DISABLED" {
		t.Fatal(status, e)
	}
}

func TestBackendRechecksWALAfterNativeCallbacks(t *testing.T) {
	h := newHarness(t)
	_, _, p, r := h.stage(t)
	h.b.opts.Installed = profileFunc(func(context.Context) error {
		r.Phase = "PREPARED"
		return h.b.opts.Journal.Save(r)
	})
	if _, e := h.b.Apply(context.Background(), p); e == nil {
		t.Fatal("superseded authority accepted")
	}
	if h.pub.writes != 0 || h.services.calls != 0 || h.b.uncertain {
		t.Fatal("superseded WAL changed live state")
	}
}
