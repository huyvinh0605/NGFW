package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/routing"
)

type activationClock struct{ ticks int64 }

func (c *activationClock) Now() time.Time    { return time.Unix(100, 0).Add(time.Duration(c.ticks)).UTC() }
func (c *activationClock) BoottimeNS() int64 { return c.ticks }

type activationRig struct {
	t                    *testing.T
	coordinator          *NetworkServicesCoordinator
	deps                 NetworkServicesDeps
	old, target, running domain.Config
	generation           uint64
	current, restored    dataplane.ActivationSnapshot
	clock                activationClock
	trace                []string
	fail                 string
	failed               bool
	ready                bool
	cancel               context.CancelFunc
}

func (r *activationRig) step(ctx context.Context, name string) error {
	r.trace = append(r.trace, name)
	if e := ctx.Err(); e != nil {
		return e
	}
	if strings.HasPrefix(name, "restore") && ctx.Err() != nil {
		r.t.Fatal("compensation inherited canceled caller")
	}
	if r.fail == name && !r.failed {
		r.failed = true
		if r.cancel != nil {
			r.cancel()
		}
		return errors.New("injected activation fault")
	}
	return nil
}
func (r *activationRig) mutation(ctx context.Context, name string) error {
	if _, ok, e := r.deps.Journal.Load(); e != nil || !ok {
		r.t.Fatal("runtime mutation without durable valid WAL", name, e)
	}
	return r.step(ctx, name)
}

type activationBackend struct{ r *activationRig }

func (b activationBackend) Prepare(_ context.Context, c domain.Config, g ns.Generation) (ns.Prepared, error) {
	return ns.Prepared{Subsystem: "routing", Generation: g, Digest: state.Digest([]byte(configDigest(c)))}, nil
}
func (b activationBackend) Snapshot(context.Context) (ns.Snapshot, error) {
	return ns.Snapshot{Subsystem: "routing", Digest: state.Digest([]byte("before"))}, nil
}
func (b activationBackend) Reserve(ctx context.Context, _ []resources.RouteClaim) error {
	return b.r.mutation(ctx, "reserve")
}
func (b activationBackend) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	e := b.r.mutation(ctx, "routing-apply")
	return ns.ApplyReceipt{Subsystem: "routing", Digest: p.Digest, Generation: p.Generation}, e
}
func (b activationBackend) Verify(ctx context.Context, _ ns.Prepared) error {
	return b.r.step(ctx, "routing-verify")
}
func (b activationBackend) Restore(ctx context.Context, _ ns.Snapshot) error {
	return b.r.mutation(ctx, "restore-routing")
}
func (b activationBackend) Quiesce(ctx context.Context, _ ns.Snapshot) error {
	return b.r.mutation(ctx, "routing-quiesce")
}
func (b activationBackend) Status(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error) {
	return domain.RoutingStatus{}, nil
}

type activationGuard struct{ r *activationRig }

func (g activationGuard) Snapshot(context.Context) (ns.Snapshot, error) {
	return ns.Snapshot{Subsystem: "guard", Digest: state.Digest([]byte("old-guard"))}, nil
}
func (g activationGuard) Prepare(_ context.Context, _, _ domain.Config, generation ns.Generation, ready bool) (ns.Prepared, error) {
	name := "closed"
	if ready {
		name = "open"
	}
	return ns.Prepared{Subsystem: "guard", Digest: state.Digest([]byte(name)), Generation: generation}, nil
}
func (g activationGuard) Apply(ctx context.Context, p ns.Prepared) error {
	name := "closed"
	if p.Digest == state.Digest([]byte("open")) {
		name = "open"
	}
	return g.r.mutation(ctx, "guard-"+name)
}
func (g activationGuard) Verify(ctx context.Context, _ ns.Prepared) error {
	return g.r.step(ctx, "guard-verify")
}
func (g activationGuard) Restore(ctx context.Context, _ ns.Snapshot) error {
	return g.r.mutation(ctx, "restore-guard")
}

type activationReadiness struct{ r *activationRig }

func (s activationReadiness) Publish(ctx context.Context, g ns.Generation, ready bool) error {
	s.r.ready = ready
	name := "ready-false"
	if ready {
		name = "ready-true"
		if uint64(g) != s.r.generation {
			s.r.t.Fatal("readiness before Running publication")
		}
	}
	return s.r.mutation(ctx, name)
}

type activationOwnership struct{ r *activationRig }

func (o activationOwnership) PlanPublishedRestore(ctx context.Context, old, target domain.Config, g ns.Generation) (ns.OwnershipPlan, error) {
	return o.Plan(ctx, old, target, g)
}

func (o activationOwnership) Complete(ctx context.Context, _ ns.OwnershipPlan, _ bool) error {
	return o.r.step(ctx, "ownership-complete")
}

func (o activationOwnership) Plan(_ context.Context, old, target domain.Config, g ns.Generation) (ns.OwnershipPlan, error) {
	return ns.OwnershipPlan{Schema: 1, PreviousGeneration: o.r.generation, TargetGeneration: uint64(g), PreviousDigest: ns.ConfigDigest(old), TargetDigest: ns.ConfigDigest(target), PreviousManaged: domain.UsesNetworkServices(old), TargetManaged: domain.UsesNetworkServices(target), QuiesceRouting: true}, nil
}
func (o activationOwnership) Enter(ctx context.Context, _ ns.OwnershipPlan, restore bool) error {
	name := "ownership-enter"
	if restore {
		name = "restore-ownership"
	}
	return o.r.step(ctx, name)
}
func (o activationOwnership) Verify(ctx context.Context, _ []resources.RouteClaim) error {
	name := "ownership-verify-target"
	if o.r.current.Generation == 6 {
		name = "ownership-verify-previous"
	}
	return o.r.step(ctx, name)
}
func routingActivationFixture() domain.Config {
	c := config.Defaults()
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{{ID: "wan", SystemName: "wan0", ZoneID: "wan", AdminState: true, Mode: domain.InterfaceL3, IPv4Addresses: []string{"192.0.2.2/24"}}, {ID: "mgmt", SystemName: "mgmt0", ZoneID: "mgmt", AdminState: true, Mode: domain.InterfaceManagement, IPv4Addresses: []string{"192.168.100.1/24"}}}
	active := false
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"}, OSPF: &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "wan", Area: "0.0.0.0", Passive: &active}}}}}
	return c
}
func newActivationRig(t *testing.T) *activationRig {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	r := &activationRig{t: t, generation: 6, target: routingActivationFixture()}
	r.old = r.target
	r.old.NetworkServices = nil
	r.running = r.old
	var e error
	r.current, _, _, e = dataplane.PrepareM3Activation(r.old, 6, dataplane.M2CompileOptions{Epoch: 5})
	if e != nil {
		t.Fatal(e)
	}
	r.deps = NetworkServicesDeps{Journal: &state.Journal{Path: filepath.Join(root, "m5", "activation.json")}, Clock: &r.clock, Running: func() (domain.Config, uint64) { return r.running, r.generation }, CurrentSnapshot: func() (dataplane.ActivationSnapshot, bool) { return r.current, true },
		PrepareSnapshot: func(_ context.Context, c domain.Config, g uint64) (dataplane.ActivationSnapshot, error) {
			s, _, _, e := dataplane.PrepareNetworkServicesActivation(c, g, dataplane.M2CompileOptions{Epoch: 6})
			return s, e
		},
		ApplySnapshot: func(ctx context.Context, s dataplane.ActivationSnapshot) error {
			r.current = s
			return r.mutation(ctx, "legacy-apply")
		}, RestoreSnapshot: func(ctx context.Context, s dataplane.ActivationSnapshot) error {
			r.current = s
			r.restored = s
			return r.mutation(ctx, "restore-legacy")
		},
		VerifySnapshot: func(ctx context.Context, s dataplane.ActivationSnapshot) error {
			name := "legacy-verify-target"
			if s.Generation == 6 {
				name = "legacy-verify-previous"
			}
			return r.step(ctx, name)
		}, FinalizeSnapshot: func(ctx context.Context, _ domain.Config, _ uint64) error { return r.step(ctx, "legacy-finalize") }, LegacyApply: func(ctx context.Context, _ domain.Config, _ uint64) error { return r.step(ctx, "legacy-disabled") },
		Routing: func(context.Context) (routing.RoutingBackend, error) {
			r.trace = append(r.trace, "backend-provider")
			return activationBackend{r}, nil
		}, Guard: activationGuard{r}, Readiness: activationReadiness{r}, Ownership: activationOwnership{r}}
	r.coordinator, e = NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.coordinator.Recover(context.Background(), r.running, r.generation); e != nil {
		t.Fatal(e)
	}
	r.trace = nil
	return r
}
func TestNetworkCoordinatorAbsentRecoveryAndDisabledPathHaveNoM5IO(t *testing.T) {
	r := newActivationRig(t)
	if len(r.trace) != 0 {
		t.Fatal(r.trace)
	}
	if _, e := os.Stat(filepath.Dir(r.deps.Journal.Path)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("disabled recovery created state")
	}
	if e := r.coordinator.Prepare(context.Background(), r.old, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(context.Background(), r.old, 7); e != nil {
		t.Fatal(e)
	}
	if strings.Join(r.trace, ",") != "legacy-disabled" {
		t.Fatal("disabled M5 invoked tools", r.trace)
	}
}
func TestNetworkCoordinatorPublishesOnlyAfterRunningAndSupportsDuplicateCalls(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Finalize(ctx, r.target, 7); e == nil || r.ready {
		t.Fatal("premature publication")
	}
	r.running = r.target
	r.generation = 7
	if e := r.coordinator.Finalize(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if !r.ready || r.coordinator.InFlight() {
		t.Fatal("not finalized")
	}
	if e := r.coordinator.Finalize(ctx, r.target, 7); e != nil {
		t.Fatal("retry lost reply", e)
	}
	if _, ok, e := r.deps.Journal.Load(); e != nil || ok {
		t.Fatal("WAL remained after verified publication", e)
	}
}
func TestNetworkCoordinatorFaultsRestoreExactEpochWithIndependentContext(t *testing.T) {
	for _, stage := range []string{"ready-false", "guard-closed", "reserve", "legacy-apply", "ownership-verify-target", "routing-apply", "routing-verify", "legacy-verify-target"} {
		t.Run(stage, func(t *testing.T) {
			r := newActivationRig(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.cancel = cancel
			if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
				t.Fatal(e)
			}
			oldHash := r.current.ArtifactHash
			r.fail = stage
			if e := r.coordinator.Apply(ctx, r.target, 7); e == nil {
				t.Fatal("fault not returned")
			}
			if !r.failed || r.restored.Generation != 6 || r.restored.M2Options.Epoch != 5 || r.restored.ArtifactHash != oldHash || r.ready {
				t.Fatalf("lost previous identity: %+v %v", r.restored, r.trace)
			}
			// Manager may request the same restoration after apply/persist failure.
			if e := r.coordinator.Apply(context.Background(), r.old, 6); e != nil {
				t.Fatal("duplicate compensation failed", e)
			}
			if _, ok, e := r.deps.Journal.Load(); e != nil || ok {
				t.Fatal("successful compensation retained WAL", e)
			}
		})
	}
}
func TestNetworkCoordinatorManagerPersistenceFailureRestoresBeforeFinalize(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, r.old, 6); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Finalize(ctx, r.old, 6); e != nil {
		t.Fatal(e)
	}
	if r.current.Generation != 6 || r.current.M2Options.Epoch != 5 {
		t.Fatal("persist failure recompiled old identity")
	}
}
func TestNetworkCoordinatorCrashRecoveryFollowsRunningNotJournalPhase(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-publication", true: "after-publication"}[published], func(t *testing.T) {
			r := newActivationRig(t)
			ctx := context.Background()
			if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
				t.Fatal(e)
			}
			if e := r.coordinator.Apply(ctx, r.target, 7); e != nil {
				t.Fatal(e)
			}
			if published {
				r.running = r.target
				r.generation = 7
			}
			r.trace = nil
			other, e := NewNetworkServicesCoordinator(r.deps)
			if e != nil {
				t.Fatal(e)
			}
			if e = other.Recover(ctx, r.running, r.generation); e != nil {
				t.Fatal(e)
			}
			if other.InFlight() || r.ready != published || r.current.Generation != r.generation {
				t.Fatal("wrong crash target", r.trace)
			}
			trace := strings.Join(r.trace, ",")
			if strings.Index(trace, "routing-quiesce") > strings.Index(trace, "restore-legacy") {
				t.Fatal("changed links before quiescence", trace)
			}
		})
	}
}
func TestNetworkCoordinatorUnappliedPreparationRecoveryDoesNotStartProviders(t *testing.T) {
	r := newActivationRig(t)
	if e := r.coordinator.Prepare(context.Background(), r.target, 7); e != nil {
		t.Fatal(e)
	}
	r.trace = nil
	other, e := NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = other.Recover(context.Background(), r.old, 6); e != nil {
		t.Fatal(e)
	}
	if len(r.trace) != 0 {
		t.Fatal("unused preparation caused runtime IO", r.trace)
	}
}

func TestNetworkCoordinatorPreparedRecoveryRestoresEnabledRunningBeforeNextCommit(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if err := r.coordinator.Prepare(ctx, r.target, 7); err != nil {
		t.Fatal(err)
	}
	if err := r.coordinator.Apply(ctx, r.target, 7); err != nil {
		t.Fatal(err)
	}
	r.running, r.generation = r.target, 7
	if err := r.coordinator.Finalize(ctx, r.running, 7); err != nil {
		t.Fatal(err)
	}
	previous := r.current
	next := r.target
	services := *next.NetworkServices
	routingConfig := *services.Routing
	routingConfig.RouterID = "192.0.2.3"
	services.Routing = &routingConfig
	next.NetworkServices = &services
	if err := r.coordinator.Prepare(ctx, next, 8); err != nil {
		t.Fatal(err)
	}
	// Like a new NftRunner after SIGKILL: persisted compiler metadata exists,
	// but per-process verification/readiness must be restored before mutation.
	hydrated := false
	verify, restore := r.deps.VerifySnapshot, r.deps.RestoreSnapshot
	r.deps.VerifySnapshot = func(ctx context.Context, s dataplane.ActivationSnapshot) error {
		if !hydrated {
			return errors.New("fresh process has no verified firewall activation")
		}
		return verify(ctx, s)
	}
	r.deps.RestoreSnapshot = func(ctx context.Context, s dataplane.ActivationSnapshot) error {
		hydrated = true
		return restore(ctx, s)
	}
	other, err := NewNetworkServicesCoordinator(r.deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Recover(ctx, r.running, r.generation); err != nil {
		t.Fatal(err)
	}
	if !hydrated || r.current.ArtifactHash != previous.ArtifactHash || r.current.M2Options.Epoch != previous.M2Options.Epoch {
		t.Fatal("prepared recovery did not restore the exact enabled Running snapshot")
	}
	if err := other.Prepare(ctx, next, 8); err != nil {
		t.Fatal("recovered engine cannot prepare its next commit:", err)
	}
}

func TestNetworkCoordinatorFailedCompensationKeepsWALAndBlocksNextMutation(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	restore := r.deps.RestoreSnapshot
	r.coordinator.deps.RestoreSnapshot = func(context.Context, dataplane.ActivationSnapshot) error { return errors.New("restore unavailable") }
	r.fail = "routing-apply"
	if e := r.coordinator.Apply(ctx, r.target, 7); e == nil {
		t.Fatal("missing failure")
	}
	wal, ok, e := r.deps.Journal.Load()
	if e != nil || !ok || wal.Phase != "RECOVERY_REQUIRED" {
		t.Fatal("lost recovery evidence", wal.Phase, e)
	}
	if e = r.coordinator.Prepare(ctx, r.target, 7); e == nil {
		t.Fatal("new mutation during unresolved recovery")
	}
	r.deps.RestoreSnapshot = restore
	other, e := NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = other.Recover(ctx, r.old, 6); e != nil {
		t.Fatal(e)
	}
	if other.InFlight() {
		t.Fatal("recovery did not finish")
	}
}
func TestNetworkCoordinatorCorruptWALAndUnrelatedRunningDoNotTouchRuntime(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "unrelated-running", true: "corrupt-wal"}[corrupt], func(t *testing.T) {
			r := newActivationRig(t)
			ctx := context.Background()
			if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
				t.Fatal(e)
			}
			r.trace = nil
			if corrupt {
				if e := os.WriteFile(r.deps.Journal.Path, []byte(`{"record":{},"sha256":"bad"}`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			other, e := NewNetworkServicesCoordinator(r.deps)
			if e != nil {
				t.Fatal(e)
			}
			generation := uint64(8)
			if corrupt {
				generation = 6
			}
			if e = other.Recover(ctx, r.old, generation); e == nil {
				t.Fatal("invalid recovery accepted")
			}
			if len(r.trace) != 0 {
				t.Fatal("untrusted journal reached runtime", r.trace)
			}
		})
	}
}
func TestNetworkCoordinatorAcceptedDisableHasNoDaemonProbeOnNextBoot(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	r.running = r.target
	r.generation = 7
	if e := r.coordinator.Finalize(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	disabled := r.target
	disabled.NetworkServices = domain.CloneNetworkServices(disabled.NetworkServices)
	disabled.NetworkServices.Enabled = false
	if e := r.coordinator.Prepare(ctx, disabled, 8); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, disabled, 8); e != nil {
		t.Fatal(e)
	}
	r.running = disabled
	r.generation = 8
	if e := r.coordinator.Finalize(ctx, disabled, 8); e != nil {
		t.Fatal(e)
	}
	r.trace = nil
	other, e := NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = other.Recover(ctx, disabled, 8); e != nil {
		t.Fatal(e)
	}
	if len(r.trace) != 0 || other.InFlight() {
		t.Fatal("disabled boot invoked a daemon", r.trace)
	}
	legacy := disabled
	legacy.NetworkServices = nil
	legacy.MaxSessions++
	if e := other.Recover(ctx, legacy, 8); e == nil {
		t.Fatal("accepted a different Running at the recorded generation")
	}
	if e := other.Recover(ctx, legacy, 9); e != nil {
		t.Fatalf("later legacy Running could not boot: %v", e)
	}
	if len(r.trace) != 0 || other.InFlight() {
		t.Fatal("later legacy boot replayed disabled M5 state", r.trace)
	}
}
