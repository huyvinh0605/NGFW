package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
)

type readNetworkClock struct{}

func (readNetworkClock) Now() time.Time    { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }
func (readNetworkClock) BoottimeNS() int64 { return int64(time.Second) }

func TestNetworkServicesStatusDoesNotExecuteToolsOrEnableActivation(t *testing.T) {
	m, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	applies := 0
	s := NewRuntimeServiceAdapter(nil, m, func(context.Context, domain.Config) error { applies++; return nil })
	if _, err = s.NetworkServicesCapabilities(context.Background()); !errors.Is(err, domain.ErrNetworkServicesUnsupported) {
		t.Fatal(err)
	}
	r, err := status.NewRuntime(readNetworkClock{}, domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"ha"}})
	if err != nil {
		t.Fatal(err)
	}
	s.NetworkServices = r
	if err = r.Cache.Publish(status.Snapshot{Generation: 1, ObservedAt: readNetworkClock{}.Now(), Views: []status.View{{Subsystem: "ha", Name: "groups", Status: domain.SubsystemStatus{State: "DISABLED"}}}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		p, e := s.NetworkServicesStatus(context.Background(), domain.NetworkStatusQuery{Subsystem: "ha"})
		if e != nil || p.Status.State != "DISABLED" {
			t.Fatal(p, e)
		}
	}
	target := config.Defaults()
	target.NetworkServices = &domain.NetworkServicesConfig{Schema: 1}
	if _, err = s.CommitConfig(context.Background(), target, 0, "test", "", "same-id"); err == nil {
		t.Fatal("cache-only wiring authorized activation")
	}
	if applies != 0 || m.Candidate().NetworkServices != nil || m.Running().NetworkServices != nil {
		t.Fatal("read surface changed dataplane/config")
	}
}

func TestInstalledNetworkServicesStatusRejectsPreviousRunning(t *testing.T) {
	ctx := context.Background()
	rig := newActivationRig(t)
	m, err := config.NewManager(t.TempDir(), rig.old)
	if err != nil {
		t.Fatal(err)
	}
	rig.coordinator.deps.Running = func() (domain.Config, uint64) {
		return m.Running(), m.Version().Version
	}
	first, err := m.Commit("test", "initial", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := NewRuntimeServiceAdapter(nil, m, nil)
	if err := s.InstallRoutingCoordinator(rig.coordinator); err != nil {
		t.Fatal(err)
	}
	reader, err := status.NewRuntime(&rig.clock, rig.coordinator.CompiledCapabilities())
	if err != nil {
		t.Fatal(err)
	}
	s.NetworkServices = reader
	snapshot := status.Snapshot{Generation: first.Version, ObservedAt: rig.clock.Now(), Views: []status.View{
		{Subsystem: "routing", Name: "summary", Status: domain.SubsystemStatus{State: "DISABLED"}},
	}}
	if err := reader.Cache.Publish(snapshot); err != nil {
		t.Fatal(err)
	}
	query := domain.NetworkStatusQuery{Subsystem: "routing"}
	if page, err := s.NetworkServicesStatus(ctx, query); err != nil || page.Generation != first.Version {
		t.Fatal(page, err)
	}
	if _, err := m.Commit("test", "updated", first.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NetworkServicesStatus(ctx, query); !errors.Is(err, domain.ErrNetworkStatusUnavailable) {
		t.Fatal("old status survived Running version change", err)
	}
}
