//go:build linux

package runtime

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
)

// Supervisor composes existing owners. It adds no policy/session tracker and
// never publishes a kernel selector or interprets cached config as acceptance.
type Supervisor struct {
	mu                sync.Mutex
	op                chan struct{}
	config            SupervisorConfig
	squid             *SquidPreparation
	native            *NativePools
	services          *RequestServices
	peer              *peerGuard
	allocations       []*workerAllocation
	localCapacity     *WorkerCapacity
	observation       RuntimeObservation
	observed          time.Time
	failure           error
	quiescing, closed bool
	runStarted        bool
	cancel            context.CancelFunc
	done              chan struct{}
}

func (c SupervisorConfig) validate(ctx context.Context) ([]ProcessLimits, error) {
	p := c.Control
	h := control.Heartbeat{Runtime: p.Runtime, PreparationID: p.PreparationID, DescriptorDigest: p.DescriptorDigest, Sequence: 1, Phase: "STARTING", Components: p.Components, HTTPReady: p.HTTPReady, TLSReady: p.TLSReady, CAFingerprint: p.CAFingerprint}
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || h.Validate() != nil || !p.HTTPReady || p.TLSReady != c.Squid.HTTP.TLSRequired || p.TLSReady != (p.CAFingerprint != "") || p.TLSReady && (c.Squid.HTTP.TLS == nil || c.Squid.HTTP.TLS.Fingerprint != p.CAFingerprint) || c.NativeWorkers < 1 || c.NativeWorkers > 16 || len(c.Native) < 1 || len(c.Native) > c.NativeWorkers || c.Pending < 0 || c.Pending > 128 || c.Squid.HTTP.Runtime != p.Runtime || c.Services.Runtime != p.Runtime || c.Services.Gate == nil || c.Services.Budget == nil || c.Services.Native != nil || c.Services.AuthorizeBridge != nil || c.Services.AuthorizeICAP != nil || c.Services.Bridge == nil || c.Services.ICAP == nil || c.Start.UID == 0 || c.Start.GID == 0 {
		return nil, ErrResource
	}
	ns, e := netNamespace("self")
	if e != nil || ns != c.Start.NamespaceInode {
		return nil, ErrResource
	}
	if c.Services.Bridge.Addr().String() != c.Squid.HTTP.BridgeSocket || c.Services.ICAP.Addr().(*net.TCPAddr).AddrPort() != c.Squid.HTTP.ICAP {
		return nil, ErrResource
	}
	if _, _, e = c.Squid.validate(ctx); e != nil {
		return nil, e
	}
	_, squidFile, e := c.Squid.Bundle.Artifact("bin/squid")
	if e != nil {
		return nil, e
	}
	executable, e := os.Executable()
	if e != nil || trustedPath(executable) != nil {
		return nil, ErrArtifact
	}
	var serviceDigest string
	for _, v := range p.Components {
		if v.Epoch != p.Runtime.WorkerEpoch || v.Ready != v.Processes || v.Quarantined != 0 {
			return nil, ErrArtifact
		}
		switch v.Kind {
		case "SQUID":
			if v.Processes != 1 || v.ArtifactDigest != squidFile.SHA256 {
				return nil, ErrArtifact
			}
		case "NATIVE":
			if int(v.Processes) != c.NativeWorkers || v.ArtifactDigest != c.Squid.Bundle.pin.ManifestSHA256 {
				return nil, ErrArtifact
			}
		case "BROKER", "ICAP":
			if v.Processes != 1 || serviceDigest != "" && v.ArtifactDigest != serviceDigest {
				return nil, ErrArtifact
			}
			serviceDigest = v.ArtifactDigest
		}
	}
	info, e := os.Stat(executable)
	if e != nil || info.Size() < 1 || info.Size() > 128<<20 {
		return nil, ErrArtifact
	}
	if verifyFile(ctx, executable, ArtifactFile{SHA256: serviceDigest, Bytes: gateipc.WebUint64(info.Size())}) != nil {
		return nil, ErrArtifact
	}
	limits := []ProcessLimits{c.Squid.Resources}
	count := 0
	for _, n := range c.Native {
		if n.Bundle == nil || n.Bundle.root != c.Squid.Bundle.root || n.Bundle.pin != c.Squid.Bundle.pin || n.Capacity != c.Squid.Capacity || n.Artifacts.RuntimeEpoch != p.Runtime.RuntimeEpoch || n.Count < 1 || n.Count > 16 {
			return nil, ErrArtifact
		}
		if _, _, e = n.validate(ctx); e != nil {
			return nil, e
		}
		count += n.Count
		for i := 0; i < n.Count; i++ {
			limits = append(limits, n.Resources)
		}
	}
	if count != c.NativeWorkers {
		return nil, ErrResource
	}
	return limits, nil
}

// Ownership transfers only after validation and atomic aggregate reservation.
// A non-nil handle is retained on later failure, even when cleanup is pending.
func PrepareSupervisor(ctx, lifetime context.Context, c SupervisorConfig) (*Supervisor, error) {
	if lifetime == nil || lifetime.Err() != nil {
		return nil, ErrResource
	}
	limits, err := c.validate(ctx)
	if err != nil {
		return nil, err
	}
	a, err := c.Squid.Capacity.reserveSet(limits)
	if err != nil {
		return nil, err
	}
	var maximum WorkerCapacityUsage
	for _, v := range limits {
		maximum.Workers++
		maximum.MemoryBytes += v.MemoryBytes
		maximum.PIDs += uint64(v.PIDs)
	}
	local, err := NewWorkerCapacity(maximum)
	if err != nil {
		for _, v := range a {
			v.release()
		}
		return nil, err
	}
	c.Native = append([]WorkerLaunchConfig(nil), c.Native...)
	c.Control.Components = append(control.Components(nil), c.Control.Components...)
	c.Squid.Capacity = local
	for i := range c.Native {
		c.Native[i].Capacity = local
	}
	monitor, cancel := context.WithCancel(lifetime)
	s := &Supervisor{config: c, op: make(chan struct{}, 1), peer: &peerGuard{runtime: c.Control.Runtime}, allocations: a, localCapacity: local, cancel: cancel, done: make(chan struct{})}
	s.op <- struct{}{}
	s.config.Services.Bridge.SetUnlinkOnClose(false)
	started := false
	fail := func(cause error) (*Supervisor, error) {
		if !started {
			close(s.done)
		}
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		return s, errors.Join(cause, s.Close(cleanup))
	}
	s.squid, err = PrepareSquidHTTP(ctx, c.Squid)
	if err != nil {
		return fail(err)
	}
	s.native, err = PrepareNativePools(ctx, c.Native, c.NativeWorkers, c.Pending)
	if err != nil {
		return fail(err)
	}
	sc := c.Services
	sc.Native = s.native
	sc.AuthorizeBridge = s.peer.unix
	sc.AuthorizeICAP = s.peer.tcp
	s.services, err = PrepareRequestServices(ctx, lifetime, sc)
	if err != nil {
		return fail(err)
	}
	if _, err = s.squid.startRegistered(ctx, c.Start, s.peer.register); err != nil {
		return fail(err)
	}
	if err = s.refresh(ctx); err != nil {
		return fail(err)
	}
	started = true
	go s.monitor(monitor)
	return s, nil
}

func (s *Supervisor) lock(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrResource
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.op:
		return nil
	}
}
func (s *Supervisor) unlock() { s.op <- struct{}{} }
func (s *Supervisor) refresh(ctx context.Context) error {
	s.mu.Lock()
	quiet := s.quiescing || s.closed
	s.mu.Unlock()
	if !quiet {
		if _, err := s.squid.Probe(ctx); err != nil {
			s.mu.Lock()
			quiet = s.quiescing || s.closed
			s.mu.Unlock()
			if !quiet {
				return err
			}
		}
	}
	n := s.native.Snapshot()
	r := s.services.Snapshot()
	o := RuntimeObservation{Components: append(control.Components(nil), s.config.Control.Components...), ActiveRequests: uint32(r.Usage.Requests), RawBytes: r.Usage.RawBytes, DecodedBytes: r.Usage.DecodedBytes}
	for _, p := range n.Profiles {
		o.PendingJobs += uint32(p.Pending)
	}
	for i := range o.Components {
		v := &o.Components[i]
		ready := false
		switch v.Kind {
		case "SQUID":
			ready = !quiet
		case "NATIVE":
			ready = n.Ready
		case "BROKER":
			ready = r.BridgeReady
		case "ICAP":
			ready = r.ICAPReady
		}
		if !ready {
			v.Ready = 0
		}
		v.Quarantined = 0
		if v.Kind == "NATIVE" {
			for _, p := range n.Profiles {
				v.Quarantined += uint32(p.Quarantined)
			}
		}
	}
	o.HTTPReady = !quiet && n.Ready && r.BridgeReady && r.ICAPReady
	o.TLSReady = o.HTTPReady && s.config.Control.TLSReady
	o.CAFingerprint = s.config.Control.CAFingerprint
	s.mu.Lock()
	defer s.mu.Unlock()
	// Quiesce may have started after Probe but before the service snapshots.
	// Their expected readiness loss must not poison the control loop, which
	// still needs to deliver QUIESCED. Real active-runtime failures remain fatal.
	if !s.quiescing && !s.closed && !o.HTTPReady {
		return ErrResource
	}
	if s.quiescing || s.closed {
		o.TLSReady = false
		o.HTTPReady = false
		for i := range o.Components {
			if o.Components[i].Kind == "SQUID" {
				o.Components[i].Ready = 0
			}
		}
	}
	s.observation = o
	s.observed = time.Now()
	return nil
}

// Snapshot is cached: heartbeat must never block on /proc or child Wait.
func (s *Supervisor) Snapshot() (RuntimeObservation, error) {
	if s == nil {
		return RuntimeObservation{}, ErrResource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.observation
	o.Components = append(control.Components(nil), o.Components...)
	if s.failure != nil || s.closed || s.observed.IsZero() || time.Since(s.observed) > 750*time.Millisecond {
		o.TLSReady = false
		o.HTTPReady = false
		o.TLSReady = false
		for i := range o.Components {
			o.Components[i].Ready = 0
		}
		return o, ErrResource
	}
	return o, nil
}
func (s *Supervisor) monitor(ctx context.Context) {
	defer close(s.done)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.Quiesce(cleanup)
			cancel()
			return
		case <-tick.C:
		}
		call, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		err := s.refresh(call)
		cancel()
		if err != nil {
			s.mu.Lock()
			s.failure = err
			s.observation.TLSReady = false
			s.observation.HTTPReady = false
			s.mu.Unlock()
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.Quiesce(cleanup)
			cancel()
			return
		}
	}
}
func (s *Supervisor) Activate(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	s.mu.Lock()
	blocked := s.quiescing || s.closed || s.failure != nil
	s.mu.Unlock()
	if blocked {
		return ErrResource
	}
	if err := s.refresh(ctx); err != nil {
		return err
	}
	return s.services.Activate(ctx)
}
func (s *Supervisor) quiesce(ctx context.Context) error {
	s.mu.Lock()
	s.quiescing = true
	s.observation.TLSReady = false
	s.observation.HTTPReady = false
	for i := range s.observation.Components {
		if s.observation.Components[i].Kind == "SQUID" {
			s.observation.Components[i].Ready = 0
		}
	}
	s.mu.Unlock()
	var serviceErr error
	if s.services != nil {
		serviceErr = s.services.Quiesce(ctx)
	}
	if s.squid != nil {
		if err := s.squid.Close(ctx); err != nil {
			return err
		}
		if s.services != nil {
			if err := s.services.broker.ReleaseReapedConnector(s.config.Control.Runtime); err != nil {
				return err
			}
		}
	}
	s.peer.disable()
	return serviceErr
}

// Quiesce currently aborts/reaps the owned Squid to stop even an already
// authorized writer. It produces no graceful drain or Engine barrier receipt.
func (s *Supervisor) Quiesce(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	return s.quiesce(ctx)
}

// ReapForBarrier only acknowledges this single-writer configuration. Close
// waits for the Squid process and empty owned cgroup before retiring leases.
func (s *Supervisor) ReapForBarrier(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()
	if s.squid == nil || s.services == nil {
		return ErrResource
	}
	return s.quiesce(ctx)
}

func (s *Supervisor) Close(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	var errs []error
	errs = append(errs, s.quiesce(ctx))
	if s.native != nil {
		errs = append(errs, s.native.Close(ctx))
	}
	if s.services != nil {
		errs = append(errs, s.services.Close(ctx))
	} else {
		_ = s.config.Services.Bridge.Close()
		_ = s.config.Services.ICAP.Close()
	}
	if s.config.Services.Budget.Snapshot() != (body.Usage{}) || s.localCapacity.Snapshot() != (WorkerCapacityUsage{}) {
		errs = append(errs, ErrResourceBusy)
	}
	err := errors.Join(errs...)
	if err == nil {
		for _, v := range s.allocations {
			v.release()
		}
		s.allocations = nil
	}
	s.unlock()
	select {
	case <-s.done:
	case <-ctx.Done():
		err = errors.Join(err, ctx.Err())
	}
	return err
}

var _ HeartbeatResources = (*Supervisor)(nil)

// Run owns the authenticated control loop and final cleanup. It uses the same
// pinned Gate client as request services; callers cannot inject directives or
// substitute resource observations. A failed epoch is never resumed.
func (s *Supervisor) Run(ctx context.Context) (err error) {
	if err = s.lock(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	blocked := s.runStarted || s.quiescing || s.closed || s.failure != nil
	if !blocked {
		s.runStarted = true
	}
	s.mu.Unlock()
	s.unlock()
	if blocked {
		return ErrResource
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = errors.Join(err, s.Close(cleanup))
	}()
	controller, err := NewHeartbeatController(s.config.Control, s.config.Services.Gate, s)
	if err != nil {
		return err
	}
	return controller.Run(ctx)
}
