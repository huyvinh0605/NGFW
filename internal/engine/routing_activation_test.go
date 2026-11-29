package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/routing"
)

func publishRoutingWithoutFinalizing(t *testing.T, r *activationRig) {
	t.Helper()
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	if e := r.coordinator.Apply(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	r.running, r.generation = r.target, 7
}

func TestRoutingPublishedRestorationUsesNewGenerationAndRetainsWAL(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	ctx := context.Background()
	if e := r.coordinator.PrepareRestoration(ctx, r.old, 8); e != nil {
		t.Fatal(e)
	}
	w, exists, e := r.deps.Journal.Load()
	if e != nil || !exists || w.PreviousPublished == nil || w.PreviousPublished.TargetGeneration != 7 || w.TargetGeneration != 8 {
		t.Fatal("lost publication recovery proof", w, e)
	}
	if e = r.coordinator.Apply(ctx, r.old, 8); e != nil {
		t.Fatal(e)
	}
	r.running, r.generation = r.old, 8
	if e = r.coordinator.Finalize(ctx, r.old, 8); e != nil {
		t.Fatal(e)
	}
	a, exists, e := r.coordinator.acceptedJournal().Load()
	if e != nil || !exists || a.TargetGeneration != 8 || a.PreviousPublished != nil || r.current.Generation != 8 || r.coordinator.InFlight() {
		t.Fatal("restoration was not accepted as a new generation", e)
	}
}

func TestRoutingRestorationCrashRecoversPublishedRunning(t *testing.T) {
	for _, phase := range []string{"PREPARED", "APPLYING", "QUIESCED", "RESERVED", "LEGACY_APPLIED", "EXTERNAL_APPLIED", "APPLIED", "PUBLISHED"} {
		for _, published := range []bool{false, true} {
			t.Run(phase+map[bool]string{false: "/old-running", true: "/new-running"}[published], func(t *testing.T) {
				r := newActivationRig(t)
				publishRoutingWithoutFinalizing(t, r)
				ctx := context.Background()
				if e := r.coordinator.PrepareRestoration(ctx, r.old, 8); e != nil {
					t.Fatal(e)
				}
				p := r.coordinator.pending
				if e := r.coordinator.phase(p, phase); e != nil {
					t.Fatal(e)
				}
				if published {
					r.running, r.generation = r.old, 8
				}
				restarted, e := NewNetworkServicesCoordinator(r.deps)
				if e != nil {
					t.Fatal(e)
				}
				if e = restarted.Recover(ctx, r.running, r.generation); e != nil {
					t.Fatal(e)
				}
				want := uint64(7)
				if published {
					want = 8
				}
				a, found, e := restarted.acceptedJournal().Load()
				if e != nil || !found || a.TargetGeneration != want || r.current.Generation != want || restarted.InFlight() {
					t.Fatal("restart did not follow published identity", want, a.TargetGeneration, r.current.Generation, e)
				}
			})
		}
	}
}

func TestRoutingRestorationRejectsDifferentTargetAndKeepsParentOnPrepareFault(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	ctx := context.Background()
	bad := r.old
	bad.MaxSessions++
	if e := r.coordinator.PrepareRestoration(ctx, bad, 8); e == nil {
		t.Fatal("arbitrary replacement accepted")
	}
	before, _, _ := r.deps.Journal.Load()
	r.fail = "legacy-verify-target"
	if e := r.coordinator.PrepareRestoration(ctx, r.old, 8); e == nil {
		t.Fatal("expected verification fault")
	}
	after, _, _ := r.deps.Journal.Load()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("failed Prepare overwrote published WAL")
	}
}

func TestRoutingPreparedOnlyAbortHasNoNativeMutation(t *testing.T) {
	r := newActivationRig(t)
	ctx := context.Background()
	if e := r.coordinator.Prepare(ctx, r.target, 7); e != nil {
		t.Fatal(e)
	}
	r.trace = nil
	if e := r.coordinator.Finalize(ctx, r.old, 6); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(r.trace, []string{"legacy-finalize"}) || r.coordinator.InFlight() {
		t.Fatal(r.trace)
	}
}

func TestRoutingStartupFencesOwnedAdmissionBeforeUnavailableProfile(t *testing.T) {
	r := newActivationRig(t)
	publishRoutingWithoutFinalizing(t, r)
	r.trace = nil
	r.deps.Routing = func(context.Context) (routing.RoutingBackend, error) {
		if len(r.trace) < 3 || r.trace[0] != "ready-false" || r.trace[1] != "guard-closed" || r.trace[2] != "guard-verify" {
			t.Fatal("profile discovery preceded admission fence", r.trace)
		}
		return nil, domain.ErrNetworkServicesUnsupported
	}
	restarted, e := NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = restarted.Recover(context.Background(), r.running, r.generation); e == nil || !restarted.InFlight() {
		t.Fatal("unavailable profile was accepted", e)
	}
	w, found, e := r.deps.Journal.Load()
	if e != nil || !found || w.Phase != "RECOVERY_REQUIRED" || w.TargetGeneration != 7 {
		t.Fatal("recovery proof was lost", w, e)
	}
}

func TestRoutingServiceRestoresAfterPublishedLifecycleFailure(t *testing.T) {
	r := newActivationRig(t)
	m, e := config.NewManager(t.TempDir(), r.old)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 6; i++ {
		if _, e = m.Commit("test", "seed", uint64(i)); e != nil {
			t.Fatal(e)
		}
	}
	r.deps.Running = func() (domain.Config, uint64) {
		r.running, r.generation = m.Running(), m.Version().Version
		return r.running, r.generation
	}
	r.coordinator, e = NewNetworkServicesCoordinator(r.deps)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.coordinator.Recover(context.Background(), m.Running(), 6); e != nil {
		t.Fatal(e)
	}
	s := NewRuntimeServiceAdapter(nil, m, nil)
	s.ApplyGeneration = r.deps.LegacyApply
	if e = s.InstallRoutingCoordinator(r.coordinator); e != nil {
		t.Fatal(e)
	}
	s.AfterActivate = func(_ context.Context, _ domain.Config, g uint64) error {
		if g == 7 {
			return errors.New("injected post-publication lifecycle failure")
		}
		return nil
	}
	v, e := s.CommitConfig(context.Background(), r.target, 6, "admin", "enable routing", "failed-operation")
	if e == nil || !strings.Contains(e.Error(), "injected") || v.Version != 8 || m.Version().Version != 8 || m.Running().NetworkServices != nil || r.coordinator.InFlight() {
		t.Fatal("published failure did not restore through new generation", v.Version, e)
	}
	for _, value := range []*domain.NetworkServicesConfig{
		{Schema: 1, WAN: &domain.WANMultiLinkConfig{}}, {Schema: 1, HA: &domain.VRRPConfig{}}, {Schema: 1, LoadBalancer: &domain.HAProxyConfig{}},
	} {
		bad := r.old
		bad.NetworkServices = value
		if _, e = s.CommitConfig(context.Background(), bad, 8, "admin", "unsupported", ""); e == nil || !strings.Contains(e.Error(), "M5_CAPABILITY_UNSUPPORTED") {
			t.Fatal(e)
		}
	}
}
