package main

import (
	"context"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha"
	"github.com/kltngfw/ngfw/internal/ha/keepalived"
	"github.com/kltngfw/ngfw/internal/ha/readiness"
	"github.com/kltngfw/ngfw/internal/loadbalancer"
	"github.com/kltngfw/ngfw/internal/loadbalancer/haproxy"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/nftguard"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const lbAccount = "ngfw-haproxy"
const lbActive = "/etc/ngfw/network-services/active/haproxy"

func serviceAccount(name string) (uint32, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, domain.ErrNetworkServicesUnsupported
	}
	group, err := user.LookupGroup(name)
	if err != nil || group.Gid != u.Gid {
		return 0, 0, domain.ErrNetworkServicesUnsupported
	}
	uid, uerr := strconv.ParseUint(u.Uid, 10, 32)
	gid, gerr := strconv.Atoi(u.Gid)
	if uerr != nil || gerr != nil || uid == 0 || gid <= 0 {
		return 0, 0, domain.ErrNetworkServicesUnsupported
	}
	return uint32(uid), gid, nil
}

func newHAProxy(artifacts *state.ArtifactStore, uid uint32, gid int, runner ex.Runner, clock ns.Clock, wal *state.Journal, guard *nftguard.Backend) (func(context.Context) (loadbalancer.LoadBalancerBackend, error), error) {
	backend, err := haproxy.NewHAProxyBackend(haproxy.Options{
		Runner: runner, Services: ex.Systemd{Runner: runner}, Artifacts: artifacts, Clock: clock,
		Installed: ex.HAProxyInstalledProfile{}, Journal: wal, Guard: guard, Profile: haproxy.ProfileUbuntu28,
		Secrets:   ex.FileSecrets{Root: "/etc/ngfw/network-services/secrets"},
		Publisher: haproxy.FilePublication{ConfigPath: lbActive + "/haproxy.cfg", SecretDirectory: lbActive + "/secrets", GroupID: gid},
		Runtime:   haproxy.UnixRuntime{ServiceUID: uid},
		ListenCheck: func(ctx context.Context, old, target domain.Config) error {
			return haproxy.CheckListeners(ctx, old, target, uid)
		},
	})
	if err != nil {
		return nil, err
	}
	return func(context.Context) (loadbalancer.LoadBalancerBackend, error) { return backend, nil }, nil
}

func newKeepalived(artifacts *state.ArtifactStore, runner ex.Runner, clock ns.Clock, observations resources.KernelObserver, wal *state.Journal,
	guard *nftguard.Backend) (*keepalived.Backend, func(context.Context) (ha.HABackend, error), error) {
	services := ex.Systemd{Runner: runner}
	reader, err := keepalived.NewRuntime(keepalived.RuntimeOptions{
		Services: services, Kernel: observations, Clock: clock, Dump: keepalived.ProtectedDump{},
		Processes: keepalived.PIDFDSource{Runner: runner, Services: services},
	})
	if err != nil {
		return nil, nil, err
	}
	backend, err := keepalived.NewKeepalivedBackend(keepalived.Options{
		ConfigTest: keepalived.SystemdConfigTest(runner), Services: services, Artifacts: artifacts, Clock: clock, Runtime: reader,
		Publisher: keepalived.FilePublication{}, Kernel: observations, Installed: ex.KeepalivedInstalledProfile{SystemdPreflight: true},
		Journal: wal, Guard: guard, Readiness: keepalived.FileReadinessGate{Clock: clock, BootID: readiness.BootID}, Profile: ex.KeepalivedProfileID,
	})
	if err != nil {
		return nil, nil, err
	}
	return backend, func(context.Context) (ha.HABackend, error) { return backend, nil }, nil
}

// Serializes file publication, including false heartbeats during an activation.
// The authority callback is only invoked while the publication mutex is held.
type haPublication struct {
	mu         sync.Mutex
	sink       *readiness.Sink
	generation ns.Generation
	digest     string
	running    func() (domain.Config, uint64)
	current    func() (dataplane.ActivationSnapshot, bool)
	monitor    *keepalived.Monitor
	services   ex.ServiceManager
	verify     func(context.Context, dataplane.ActivationSnapshot) error
	m1Verified bool
}

func newHAPublication(gid int, clock ns.Clock, services ex.ServiceManager, running func() (domain.Config, uint64),
	current func() (dataplane.ActivationSnapshot, bool),
	verify func(context.Context, dataplane.ActivationSnapshot) error) (*haPublication, error) {
	p := &haPublication{running: running, current: current, services: services, verify: verify}
	sink, err := readiness.NewSink(readiness.Options{Clock: clock, BootID: readiness.BootID, Authority: p.authority,
		Publisher: state.RuntimeFile{Path: readiness.Path, GroupID: gid}})
	if err != nil {
		return nil, err
	}
	p.sink = sink
	return p, nil
}

func (p *haPublication) verifyIdentity() (domain.Config, bool) {
	cfg, g := p.running()
	applied, ok := p.current()
	valid := p.digest != "" && uint64(p.generation) == g && ok && applied.Generation == g &&
		p.digest == ns.ConfigDigest(cfg) && p.digest == ns.ConfigDigest(applied.Config)
	return cfg, valid
}

func (p *haPublication) authority(ctx context.Context) (readiness.Authority, error) {
	cfg, valid := p.verifyIdentity()
	valid = valid && p.m1Verified
	dependencies := map[string]bool{"ENGINE": valid, "M1": valid}
	if valid {
		requests := map[string]bool{}
		for _, group := range cfg.NetworkServices.HA.Groups {
			for _, id := range group.TrackSubsystems {
				requests[id] = true
			}
		}
		checkCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
		defer cancel()
		for _, service := range []struct {
			dependency string
			unit       ex.ServiceID
		}{{"FRR", ex.FRRService}, {"HAPROXY", ex.HAProxyService}} {
			if requests[service.dependency] {
				s, err := p.services.Inspect(checkCtx, service.unit)
				dependencies[service.dependency] = err == nil && s.Loaded && s.Active && s.PID > 0
			}
		}
	}
	return readiness.Authority{Generation: p.generation, Verified: valid, Dependencies: dependencies}, nil
}

func (p *haPublication) Withdraw(ctx context.Context, g ns.Generation) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.generation, p.digest = g, ""
	p.m1Verified = false
	return p.sink.Publish(ctx, g, false)
}

func (p *haPublication) Accept(ctx context.Context, cfg domain.Config, g ns.Generation) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.monitor != nil && g != 0 {
		if err := p.monitor.Configure(cfg, g); err != nil {
			return err
		}
	}
	if !domain.UsesNetworkServices(cfg) || cfg.NetworkServices.HA == nil || !cfg.NetworkServices.HA.Enabled {
		// The transaction already wrote false. Stop renewing after disable.
		p.generation, p.digest, p.m1Verified = 0, "", false
		return nil
	}
	p.generation, p.digest = g, ns.ConfigDigest(cfg)
	p.m1Verified = true // The coordinator verified the exact applied snapshot.
	return p.sink.Publish(ctx, g, true)
}

func (p *haPublication) monitorAuthority(ctx context.Context) (keepalived.StatusAuthority, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.verifyIdentity()
	return keepalived.StatusAuthority{Generation: p.generation, ConfigDigest: p.digest, InFlight: !ok}, ctx.Err()
}

func (p *haPublication) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.refresh(ctx)
		}
	}
}

func (p *haPublication) refresh(ctx context.Context) {
	p.mu.Lock()
	generation, digest := p.generation, p.digest
	if digest == "" {
		if generation != 0 {
			_ = p.sink.Publish(ctx, generation, false)
		}
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	// Sample only while that snapshot remains the accepted one. A concurrent
	// Withdraw publishes false immediately without waiting for readback tools.
	applied, ok := p.current()
	verified := false
	if ok && applied.Generation == uint64(generation) && ns.ConfigDigest(applied.Config) == digest {
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		verified = p.verify(checkCtx, applied) == nil
		cancel()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.generation == generation && p.digest == digest {
		p.m1Verified = verified
		_ = p.sink.Publish(ctx, generation, verified)
	}
}
