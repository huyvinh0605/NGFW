package main

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	"github.com/kltngfw/ngfw/internal/ha"
	"github.com/kltngfw/ngfw/internal/ha/keepalived"
	"github.com/kltngfw/ngfw/internal/loadbalancer"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/nftguard"
	"github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/networkservices/ownership"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
	"github.com/kltngfw/ngfw/internal/routing"
	"github.com/kltngfw/ngfw/internal/routing/frr"
	"github.com/kltngfw/ngfw/internal/wan"
)

type routingServices struct {
	coordinator *engine.NetworkServicesCoordinator
	reads       *status.Runtime
	ha          *haPublication
}

// This routing-only publication sink is deliberately not an HA readiness file.
// It keeps the latest transaction result in place and never emits an event.
type routingPublication struct {
	mu         sync.Mutex
	generation ns.Generation
	ready      bool
}

func (p *routingPublication) Publish(ctx context.Context, g ns.Generation, ready bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.generation, p.ready = g, ready
	return nil
}

// Routing assembly is an explicit opt-in until installed-unit and appliance
// acceptance is complete. Missing/disabled M5 preserves the legacy apply path.
// Constructors do not start daemons or change kernel state. The lazy provider
// verifies the fixed installed profile again at each adapter preflight.
func newRoutingServices(ctx context.Context, enabled bool, stateDir string, m *config.Manager, network *dataplane.NetworkReconciler, controller *dataplane.Controller,
	options func(domain.Config) dataplane.M2CompileOptions,
	legacy, finalize func(context.Context, domain.Config, uint64) error) (*routingServices, error) {
	root, err := filepath.Abs(filepath.Join(stateDir, "network-services"))
	if err != nil {
		return nil, err
	}
	wal := &state.Journal{Path: filepath.Join(root, "activation.json")}
	accepted := &state.Journal{Path: filepath.Join(root, "accepted.json")}
	if !enabled {
		for _, j := range []*state.Journal{wal, accepted} {
			r, found, e := j.Load()
			if e != nil {
				return nil, e
			}
			if found && (j == wal || domain.UsesNetworkServices(r.TargetConfig)) {
				return nil, errors.New("M5_RECOVERY_REQUIRED: enable routing assembly to recover owned state")
			}
		}
		if m.Running().NetworkServices != nil {
			return nil, domain.ErrNetworkServicesUnsupported
		}
		return nil, nil
	}
	clock := ns.SystemClock{}
	artifacts, err := state.NewArtifactStore(filepath.Join(root, "artifacts"))
	if err != nil {
		return nil, err
	}
	retention := []state.RetentionStore{{Store: artifacts, Manifest: "active-routing.json", Subsystems: []string{"routing", "guard"}}}
	runner := ex.NewRunner()
	observations := observer.IPObserver{Runner: runner}
	lease, err := wan.NewSysctlLease(wan.LeaseOptions{
		JournalPath: filepath.Join(root, "wan-lease.json"),
		Access:      wan.ProcSysctl{},
		Kernel:      observations,
		Clock:       clock,
		BootID: func() (string, error) {
			id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			return strings.TrimSpace(string(id)), err
		},
	})
	if err != nil {
		return nil, err
	}
	wanObserver, err := wan.NewObserver(wan.ObserverOptions{Kernel: observations, Clock: clock, VerifyECMP: lease.VerifyConfig})
	if err != nil {
		return nil, err
	}
	ownershipObservations := observations
	ownershipObservations.PolicyRules = true
	planner, err := ownership.NewPlanner(ownership.PlannerOptions{Observer: ownershipObservations, CurrentSnapshot: controller.CurrentActivationSnapshot, Accepted: accepted, Pending: wal})
	if err != nil {
		return nil, err
	}
	running := func() (domain.Config, uint64) {
		before := m.Version().Version
		value := m.Running()
		if before != m.Version().Version {
			return domain.Config{}, 0
		}
		return value, before
	}
	var lbUID uint32
	var lbGID int
	lbEnabled := os.Getenv("NGFW_M5_HAPROXY") == "1"
	if lbEnabled {
		lbUID, lbGID, err = serviceAccount(lbAccount)
		if err != nil {
			return nil, err
		}
	}
	guard, err := nftguard.NewBackend(nftguard.Options{Runner: runner, Artifacts: artifacts, Journal: wal, Running: running, ServiceUID: lbUID})
	if err != nil {
		return nil, err
	}
	var lbProvider func(context.Context) (loadbalancer.LoadBalancerBackend, error)
	if lbEnabled {
		store, e := state.NewArtifactStore(filepath.Join(root, "haproxy"))
		if e != nil {
			return nil, e
		}
		retention = append(retention, state.RetentionStore{Store: store, Manifest: "active-haproxy.json", Subsystems: []string{"load_balancer"}})
		lbProvider, err = newHAProxy(store, lbUID, lbGID, runner, clock, wal, guard)
		if err != nil {
			return nil, err
		}
	}
	var haProvider func(context.Context) (ha.HABackend, error)
	var haReady *haPublication
	if os.Getenv("NGFW_M5_VRRP") == "1" {
		_, gid, e := serviceAccount("ngfw-ha")
		if e != nil {
			return nil, e
		}
		haReady, err = newHAPublication(gid, clock, ex.Systemd{Runner: runner}, running, controller.CurrentActivationSnapshot, controller.VerifyActivation)
		if err != nil {
			return nil, err
		}
		var backend *keepalived.Backend
		store, e := state.NewArtifactStore(filepath.Join(root, "keepalived"))
		if e != nil {
			return nil, e
		}
		retention = append(retention, state.RetentionStore{Store: store, Manifest: "active-keepalived.json", Subsystems: []string{"ha"}})
		backend, haProvider, err = newKeepalived(store, runner, clock, observations, wal, guard)
		if err != nil {
			return nil, err
		}
		haReady.monitor, err = keepalived.NewMonitor(keepalived.MonitorOptions{
			Backend: backend, Clock: clock, Events: keepalived.ProtectedEvents{}, Authority: haReady.monitorAuthority,
		})
		if err != nil {
			return nil, err
		}
	}
	var backend routing.RoutingBackend
	provider := func(ctx context.Context) (routing.RoutingBackend, error) {
		if backend != nil {
			return backend, nil
		} // Coordinator serializes provider access.
		if err := (ex.FRRInstalledProfile{}).Verify(ctx); err != nil {
			return nil, err
		}
		group, err := user.LookupGroup("frr")
		if err != nil {
			return nil, domain.ErrNetworkServicesUnsupported
		}
		gid, err := strconv.Atoi(group.Gid)
		if err != nil || gid <= 0 {
			return nil, domain.ErrNetworkServicesUnsupported
		}
		backend, err = frr.NewFRRBackend(frr.Options{Runner: runner, Services: ex.Systemd{Runner: runner}, Artifacts: artifacts,
			Secrets: ex.FileSecrets{Root: "/etc/ngfw/network-services/secrets"}, Observer: observations, Clock: clock,
			Publisher: state.RuntimeFile{Path: "/etc/ngfw/network-services/active/routing/frr.conf", GroupID: gid}, Installed: ex.FRRInstalledProfile{}, Profile: frr.ProfileUbuntu844})
		return backend, err
	}
	prepare := func(ctx context.Context, c domain.Config, g uint64) (dataplane.ActivationSnapshot, error) {
		s, _, _, err := controller.PrepareActivation(c, g, options(c), true)
		if err != nil {
			return s, err
		}
		return controller.PreflightSnapshot(ctx, s)
	}
	legacyWithEnvelope := func(ctx context.Context, c domain.Config, g uint64) error {
		if c.NetworkServices == nil {
			return legacy(ctx, c, g)
		}
		s, err := prepare(ctx, c, g)
		if err != nil {
			return err
		}
		return controller.ApplySnapshotPrepared(ctx, s)
	}
	deps := engine.NetworkServicesDeps{Journal: wal, Clock: clock, Running: running,
		CurrentSnapshot: controller.CurrentActivationSnapshot, PrepareSnapshot: prepare, ApplySnapshot: controller.ApplySnapshotPrepared,
		RebindAdmission: controller.RebindAdmissionForRecovery,
		RestoreSnapshot: controller.ApplySnapshotPrepared, VerifySnapshot: controller.VerifyActivation, FinalizeSnapshot: finalize,
		LegacyApply: legacyWithEnvelope, Routing: provider, WAN: wanObserver, ECMP: lease, LoadBalancer: lbProvider, HA: haProvider,
		Guard: guard, Ownership: planner, Readiness: &routingPublication{}}
	deps.ReclaimArtifacts = func() error { return state.ReclaimAcceptedArtifacts(wal, accepted, retention) }
	if haReady != nil {
		deps.HAReadiness = haReady
		deps.HAStatus = haReady.monitor.Status
	}
	coordinator, err := engine.NewNetworkServicesCoordinator(deps)
	if err != nil {
		return nil, err
	}
	if !coordinator.SupportsConfig(m.Running()) {
		return nil, domain.ErrNetworkServicesUnsupported
	}
	// No native process invocation here. Package/unit integrity is reported
	// separately from protocol readiness and from complete appliance acceptance.
	caps := coordinator.CompiledCapabilities()
	caps.Probed = true
	if err = (ex.FRRInstalledProfile{}).Verify(ctx); err != nil {
		caps.UnavailableReasons = []string{"M5_INSTALLED_PROFILE_UNAVAILABLE"}
	} else {
		caps.Available = []string{"routing", "wan"}
		caps.ComponentVersions = map[string]string{"frr": "8.4.4"}
		if raw, e := state.ReadPrivate(ex.FRRProfileManifest, 64<<10, true); e == nil {
			caps.ProfileDigest = state.Digest(raw)
		}
	}
	if lbProvider != nil {
		if err := (ex.HAProxyInstalledProfile{}).Verify(ctx); err == nil {
			caps.Available = append(caps.Available, "load-balancer")
			addComponent(&caps, "haproxy", "2.8.30")
		} else {
			caps.UnavailableReasons = append(caps.UnavailableReasons, "M5_HAPROXY_PROFILE_UNAVAILABLE")
		}
	}
	if haProvider != nil {
		if err := (ex.KeepalivedInstalledProfile{SystemdPreflight: true}).Verify(ctx); err == nil {
			caps.Available = append(caps.Available, "ha")
			addComponent(&caps, "keepalived", "2.2.8")
		} else {
			caps.UnavailableReasons = append(caps.UnavailableReasons, "M5_KEEPALIVED_PROFILE_UNAVAILABLE")
		}
	}
	reads, err := status.NewRuntime(clock, caps)
	if err != nil {
		return nil, err
	}
	network.Ownership = planner
	return &routingServices{coordinator: coordinator, reads: reads, ha: haReady}, nil
}

func addComponent(caps *domain.NetworkServicesCapabilities, component, version string) {
	if caps.ComponentVersions == nil {
		caps.ComponentVersions = make(map[string]string)
	}
	caps.ComponentVersions[component] = version
}

func routingOptIn() bool { return os.Getenv("NGFW_M5_ROUTING") == "1" }
