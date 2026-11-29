package keepalived

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type GuardVerifier interface {
	VerifyClosed(context.Context, ns.Prepared) error
}
type ReadinessGate interface {
	VerifyUnready(context.Context, ns.Generation) error
}
type Options struct {
	Runner     ex.Runner
	ConfigTest ConfigTest
	Services   ex.ServiceManager
	Artifacts  *state.ArtifactStore
	Clock      ns.Clock
	Publisher  Publication
	Runtime    RuntimeReader
	Kernel     resources.KernelObserver
	Installed  ProfileVerifier
	Journal    *state.Journal
	Guard      GuardVerifier
	Readiness  ReadinessGate
	Profile    string
}
type pending struct {
	handle    ns.Prepared
	expires   int64
	attempted bool
}
type loaded struct {
	snapshot ns.Snapshot
	config   domain.Config
	raw      []byte
}
type Backend struct {
	mu                sync.Mutex
	opts              Options
	active            ns.Snapshot
	loaded, uncertain bool
	prepared          map[string]*pending
}

var _ ha.HABackend = (*Backend)(nil)

// Construction performs no IO or activation; disabled appliances need not
// install or start Keepalived. Explicit Snapshot discovers prior ownership.
func NewKeepalivedBackend(o Options) (*Backend, error) {
	if o.Profile != ex.KeepalivedProfileID || (o.Runner == nil && o.ConfigTest == nil) || o.Services == nil || o.Artifacts == nil || o.Clock == nil || o.Publisher == nil || o.Runtime == nil || o.Kernel == nil || o.Installed == nil || o.Journal == nil || !filepath.IsAbs(o.Journal.Path) || o.Guard == nil || o.Readiness == nil {
		return nil, haError("CONSTRUCT", ns.ErrValidation)
	}
	if o.ConfigTest == nil {
		o.ConfigTest = directConfigTest(o.Runner)
	}
	return &Backend{opts: o, prepared: map[string]*pending{}}, nil
}
func cloneSnapshot(s ns.Snapshot) ns.Snapshot { s.Artifacts = slices.Clone(s.Artifacts); return s }
func snapshotDigest(s ns.Snapshot) string {
	s.Digest = ""
	raw, _ := json.Marshal(s)
	return state.Digest(raw)
}
func absent() ns.Snapshot {
	s := ns.Snapshot{Subsystem: "ha"}
	s.Digest = snapshotDigest(s)
	return s
}
func asPrepared(s ns.Snapshot) ns.Prepared {
	return ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: slices.Clone(s.Artifacts)}
}
func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return haError("ARTIFACT", ns.ErrRecovery)
	}
	return nil
}
func (b *Backend) manifest() string {
	return filepath.Join(b.opts.Artifacts.Root, "active-keepalived.json")
}

func (b *Backend) Prepare(ctx context.Context, c domain.Config, g ns.Generation) (ns.Prepared, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if g == 0 || b.uncertain || (b.loaded && g < b.active.Generation) {
		return ns.Prepared{}, haError("PREPARE", ns.ErrConflict)
	}
	a, e := prepareConfig(ctx, c, RenderBindings{Generation: g}, b.opts.Artifacts, b.opts.ConfigTest, b.opts.Installed)
	if e != nil {
		return ns.Prepared{}, e
	}
	s := ns.Snapshot{Subsystem: "ha", Generation: g, WasEnabled: a.Enabled, Artifacts: []ns.ArtifactRef{a.Config, a.Intent}}
	s.Digest = snapshotDigest(s)
	if b.loaded && g == b.active.Generation && s.Digest != b.active.Digest {
		return ns.Prepared{}, haError("PREPARE", ns.ErrConflict)
	}
	// Availability is checked against the sealed intent, not the caller's
	// slices after a profile/runner callback. Only proven old VIPs are reusable.
	target, e := b.load(s)
	if e != nil {
		return ns.Prepared{}, e
	}
	old := loaded{}
	if b.loaded {
		old, e = b.load(b.active)
		if e != nil {
			return ns.Prepared{}, e
		}
	}
	if a.Enabled {
		if e := b.available(ctx, target.config, old.config); e != nil {
			return ns.Prepared{}, e
		}
	}
	now := b.opts.Clock.BoottimeNS()
	if now < 0 {
		return ns.Prepared{}, haError("PREPARE", ns.ErrUnavailable)
	}
	for k, p := range b.prepared {
		if now >= p.expires {
			delete(b.prepared, k)
		}
	}
	if len(b.prepared) >= 8 && b.prepared[s.Digest] == nil {
		return ns.Prepared{}, haError("PREPARE", ns.ErrConflict)
	}
	p := asPrepared(s)
	b.prepared[p.Digest] = &pending{handle: p, expires: now + int64(5*time.Minute)}
	p.Artifacts = slices.Clone(p.Artifacts)
	return p, nil
}
func (b *Backend) load(s ns.Snapshot) (loaded, error) {
	out := loaded{snapshot: cloneSnapshot(s)}
	if reflect.DeepEqual(s, absent()) {
		return out, nil
	}
	if s.Subsystem != "ha" || s.Generation == 0 || len(s.Artifacts) != 2 || s.Digest != snapshotDigest(s) {
		return out, haError("ARTIFACT", ns.ErrRecovery)
	}
	var raws [2][]byte
	for i, suffix := range []string{".keepalived", ".ha_intent"} {
		if !strings.HasSuffix(s.Artifacts[i].RelativePath, suffix) {
			return out, haError("ARTIFACT", ns.ErrRecovery)
		}
		raw, e := b.opts.Artifacts.Read(s.Artifacts[i])
		if e != nil {
			return out, haError("ARTIFACT", ns.ErrRecovery)
		}
		raws[i] = raw
	}
	if decode(raws[1], &out.config) != nil || haEnabled(out.config) != s.WasEnabled {
		return out, haError("ARTIFACT", ns.ErrRecovery)
	}
	want, e := Render(out.config, RenderBindings{Generation: s.Generation})
	if e != nil || !bytes.Equal(want, raws[0]) {
		return out, haError("ARTIFACT", ns.ErrRecovery)
	}
	out.raw = raws[0]
	return out, nil
}
func (b *Backend) Snapshot(ctx context.Context) (ns.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uncertain {
		return ns.Snapshot{}, haError("SNAPSHOT", ns.ErrRecovery)
	}
	if !b.loaded {
		if e := b.opts.Installed.Verify(ctx); e != nil {
			return ns.Snapshot{}, e
		}
		raw, e := state.ReadPrivate(b.manifest(), 64<<10, false)
		if errors.Is(e, os.ErrNotExist) {
			s, e := b.opts.Services.Inspect(ctx, ex.KeepalivedService)
			if e != nil || !s.Loaded || s.Active || s.PID != 0 {
				return ns.Snapshot{}, haError("SNAPSHOT", ns.ErrConflict)
			}
			b.active = absent()
		} else if e != nil || decode(raw, &b.active) != nil {
			return ns.Snapshot{}, haError("SNAPSHOT", ns.ErrRecovery)
		}
		b.loaded = true
	}
	a, e := b.load(b.active)
	if e != nil {
		return ns.Snapshot{}, e
	}
	if _, e = b.verify(ctx, a); e != nil {
		return ns.Snapshot{}, e
	}
	return cloneSnapshot(b.active), nil
}

// WAL authority includes the exact previous/target full configs and generation.
// Prepare or a file on disk alone never grants permission to reload a daemon.
func (b *Backend) authorize(ctx context.Context, a loaded, restore bool) (state.ActivationRecord, error) {
	r, ok, e := b.opts.Journal.Load()
	if e != nil || !ok {
		return r, haError("PROVENANCE", ns.ErrConflict)
	}
	matched := false
	if restore {
		if r.Phase == "PUBLISHED" {
			for _, p := range r.Prepared {
				matched = matched || reflect.DeepEqual(p, asPrepared(a.snapshot))
			}
			matched = matched && uint64(a.snapshot.Generation) == r.TargetGeneration && ns.ConfigDigest(a.config) == ns.ConfigDigest(r.TargetConfig)
		} else if r.Phase == "COMPENSATING" || r.Phase == "RECOVERY_REQUIRED" {
			for _, s := range r.Previous {
				matched = matched || reflect.DeepEqual(s, a.snapshot)
			}
			matched = matched && previousSnapshotMatches(a, r)
		} else {
			return r, haError("PROVENANCE", ns.ErrConflict)
		}
	} else {
		if r.Phase != "LEGACY_APPLIED" {
			return r, haError("PROVENANCE", ns.ErrConflict)
		}
		for _, p := range r.Prepared {
			matched = matched || reflect.DeepEqual(p, asPrepared(a.snapshot))
		}
		if uint64(a.snapshot.Generation) != r.TargetGeneration || ns.ConfigDigest(a.config) != ns.ConfigDigest(r.TargetConfig) {
			matched = false
		}
		previous := false
		for _, s := range r.Previous {
			previous = previous || reflect.DeepEqual(s, b.active)
		}
		if !previous {
			matched = false
		}
		if b.active.Generation != 0 {
			old, e := b.load(b.active)
			if e != nil || !previousSnapshotMatches(old, r) {
				matched = false
			}
		}
	}
	if !matched {
		return r, haError("PROVENANCE", ns.ErrConflict)
	}
	return r, b.fence(ctx, r, fenceGeneration(r))
}

func previousSnapshotMatches(a loaded, r state.ActivationRecord) bool {
	if !haEnabled(r.PreviousConfig) && !a.snapshot.WasEnabled && uint64(a.snapshot.Generation) <= r.PreviousGeneration {
		return true
	}
	return uint64(a.snapshot.Generation) == r.PreviousGeneration && ns.ConfigDigest(a.config) == ns.ConfigDigest(r.PreviousConfig)
}

func fenceGeneration(r state.ActivationRecord) ns.Generation {
	if (r.Phase == "COMPENSATING" || r.Phase == "RECOVERY_REQUIRED") && r.PreviousGeneration != 0 {
		return ns.Generation(r.PreviousGeneration)
	}
	return ns.Generation(r.TargetGeneration)
}

// Quiesce proves withdrawal of owned VIPs before M1 can change a link.
func (b *Backend) Quiesce(ctx context.Context, g ns.Generation) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok, err := b.opts.Journal.Load()
	if err != nil || !ok || (r.Phase != "APPLYING" && r.Phase != "COMPENSATING" && r.Phase != "PUBLISHED") || g != fenceGeneration(r) {
		return haError("QUIESCE", ns.ErrConflict)
	}
	if err := b.fence(ctx, r, g); err != nil {
		return err
	}
	return b.waitAbsent(ctx, r.PreviousConfig, r.TargetConfig)
}

func (b *Backend) fence(ctx context.Context, r state.ActivationRecord, g ns.Generation) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := b.opts.Guard.VerifyClosed(ctx, r.GuardClosed); e != nil {
		return haError("PROVENANCE", ns.ErrConflict)
	}
	if e := b.opts.Readiness.VerifyUnready(ctx, g); e != nil {
		return haError("READINESS", "M5_NOT_QUIESCED")
	}
	return nil
}
func (b *Backend) preparedValue(p ns.Prepared) (*pending, loaded, error) {
	v := b.prepared[p.Digest]
	now := b.opts.Clock.BoottimeNS()
	if !b.loaded || v == nil || !reflect.DeepEqual(v.handle, p) || now < 0 || now >= v.expires || len(p.Artifacts) != 2 {
		return nil, loaded{}, haError("APPLY", ns.ErrConflict)
	}
	raw, e := b.opts.Artifacts.Read(p.Artifacts[1])
	var c domain.Config
	if e != nil || decode(raw, &c) != nil {
		return nil, loaded{}, haError("ARTIFACT", ns.ErrRecovery)
	}
	a, e := b.load(ns.Snapshot{Subsystem: p.Subsystem, Generation: p.Generation, Digest: p.Digest, Artifacts: p.Artifacts, WasEnabled: haEnabled(c)})
	return v, a, e
}
func (b *Backend) syntax(ctx context.Context, a loaded) error {
	if !a.snapshot.WasEnabled {
		return nil
	}
	path, e := b.opts.Artifacts.Path(a.snapshot.Artifacts[0])
	if e != nil {
		return e
	}
	return checkConfig(ctx, b.opts.ConfigTest, path)
}
func (b *Backend) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, a, e := b.preparedValue(p)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	if b.uncertain {
		return ns.ApplyReceipt{}, haError("APPLY", ns.ErrRecovery)
	}
	_, e = b.authorize(ctx, a, false)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	old, e := b.load(b.active)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	// Readiness was lowered by the coordinator. JSON and kernel reads can
	// straddle MASTER -> FAULT; require convergence, not a single lucky read.
	if e = b.wait(ctx, old); e != nil {
		return ns.ApplyReceipt{}, e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return ns.ApplyReceipt{}, e
	}
	if e = b.syntax(ctx, a); e != nil {
		return ns.ApplyReceipt{}, e
	}
	if e = b.waitAbsent(ctx, old.config, a.config); e != nil {
		return ns.ApplyReceipt{}, e
	}
	// Re-read authority after callbacks and the bounded withdrawal wait.
	if _, e = b.authorize(ctx, a, false); e != nil {
		return ns.ApplyReceipt{}, e
	}
	v.attempted, b.uncertain = true, true
	if e = b.opts.Publisher.Publish(a.raw); e != nil {
		return ns.ApplyReceipt{}, haError("APPLY", "M5_APPLY_FAILED")
	}
	if e = b.control(ctx, a.snapshot.WasEnabled); e != nil {
		return ns.ApplyReceipt{}, e
	}
	return ns.ApplyReceipt{Subsystem: "ha", Digest: p.Digest, Generation: p.Generation, Changed: true}, nil
}
func (b *Backend) control(ctx context.Context, on bool) error {
	s, e := b.opts.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !s.Loaded {
		return haError("APPLY", ns.ErrUnavailable)
	}
	a := ex.Stop
	if on {
		a = ex.Start
		if s.Active {
			a = ex.Reload
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if e := b.opts.Services.Ensure(ctx, ex.KeepalivedService, a); e != nil {
		return haError("APPLY", "M5_APPLY_FAILED")
	}
	return nil
}
func (b *Backend) verify(ctx context.Context, a loaded) (domain.HAStatus, error) {
	out := domain.HAStatus{Groups: []domain.VRRPGroupStatus{}, Subsystem: domain.SubsystemStatus{State: "DISABLED"}}
	s, e := b.opts.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !s.Loaded {
		return out, haError("VERIFY", ns.ErrUnavailable)
	}
	if len(a.raw) > 0 {
		if e := b.opts.Publisher.Verify(a.raw); e != nil {
			return out, e
		}
	}
	if !a.snapshot.WasEnabled {
		if s.Active || s.PID != 0 {
			return out, haError("VERIFY", "M5_VERIFY_FAILED")
		}
		return out, nil
	}
	if !s.Active || s.PID <= 0 {
		return out, haError("VERIFY", "M5_VERIFY_FAILED")
	}
	o, e := b.opts.Runtime.Observe(ctx, a.config, a.snapshot.Generation)
	if e != nil {
		return out, e
	}
	if o.Identity.PID != s.PID {
		return out, haError("VERIFY", "M5_PROCESS_CHANGED")
	}
	return MapStatus(a.config, a.snapshot.Generation, o, b.opts.Clock)
}
func (b *Backend) wait(ctx context.Context, a loaded, scopes ...domain.Config) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		if _, e := b.verify(ctx, a); e == nil {
			if e = b.retiredAbsent(ctx, a.config, scopes...); e == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return haError("VERIFY", "M5_TIMEOUT")
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func (b *Backend) Verify(ctx context.Context, p ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, a, e := b.preparedValue(p)
	if e != nil {
		return e
	}
	if !v.attempted {
		return haError("VERIFY", ns.ErrConflict)
	}
	r, ok, e := b.opts.Journal.Load()
	if e != nil || !ok || uint64(p.Generation) != r.TargetGeneration || ns.ConfigDigest(a.config) != ns.ConfigDigest(r.TargetConfig) {
		return haError("VERIFY", ns.ErrConflict)
	}
	matched := false
	for _, prepared := range r.Prepared {
		matched = matched || reflect.DeepEqual(prepared, p)
	}
	if !matched || (r.Phase != "LEGACY_APPLIED" && r.Phase != "EXTERNAL_APPLIED" && r.Phase != "APPLIED" && r.Phase != "PUBLISHED") {
		return haError("VERIFY", ns.ErrConflict)
	}
	if e := b.wait(ctx, a, r.PreviousConfig); e != nil {
		return e
	}
	return b.accept(a.snapshot)
}

func (b *Backend) accept(s ns.Snapshot) error {
	raw, _ := json.Marshal(s)
	if e := state.AtomicPrivate(b.manifest(), raw); e != nil {
		return haError("PUBLISH", ns.ErrRecovery)
	}
	b.active, b.loaded, b.uncertain = cloneSnapshot(s), true, false
	for k, p := range b.prepared {
		if p.handle.Generation < s.Generation || p.handle.Generation == s.Generation && k != s.Digest {
			delete(b.prepared, k)
		}
	}
	return nil
}

func (b *Backend) Restore(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, e := b.load(s)
	if e != nil {
		return e
	}
	r, e := b.authorize(ctx, a, true)
	if e != nil {
		return e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return e
	}
	if e = b.syntax(ctx, a); e != nil {
		return e
	}
	// The target might have been loaded despite a timeout. Use the WAL's
	// union, not b.active alone; never replay a historical MASTER/VIP snapshot.
	if e = b.waitAbsent(ctx, r.PreviousConfig, r.TargetConfig); e != nil {
		return e
	}
	if _, e = b.authorize(ctx, a, true); e != nil {
		return e
	}
	if len(a.raw) == 0 {
		a.raw = []byte("! Generated M5 VRRP disabled; no managed resources.\n")
	}
	b.uncertain = true
	if e = b.opts.Publisher.Publish(a.raw); e != nil {
		return haError("RESTORE", "M5_APPLY_FAILED")
	}
	if e = b.control(ctx, s.WasEnabled); e != nil {
		return e
	}
	if e = b.wait(ctx, a, r.PreviousConfig, r.TargetConfig); e != nil {
		return e
	}
	return b.accept(s)
}

// VerifyActive distinguishes installed process/configuration drift from valid
// BACKUP, MASTER or FAULT state and from a transient private JSON read error.
func (b *Backend) VerifyActive(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uncertain || !b.loaded || !reflect.DeepEqual(b.active, s) {
		return haError("RECONCILE", ns.ErrRecovery)
	}
	if err := b.opts.Installed.Verify(ctx); err != nil {
		return err
	}
	active, err := b.load(s)
	if err != nil {
		return err
	}
	service, err := b.opts.Services.Inspect(ctx, ex.KeepalivedService)
	if err != nil || !service.Loaded {
		return haError("RECONCILE", ns.ErrUnavailable)
	}
	if !service.Active || service.PID <= 0 || b.opts.Publisher.Verify(active.raw) != nil {
		return haError("RECONCILE", "M5_CONFIG_DRIFT")
	}
	return nil
}

func (b *Backend) Status(ctx context.Context) (domain.HAStatus, error) {
	// Status is called by a cancellable cache worker. A long activation must
	// not make it wait past its deadline for the lifecycle mutex.
	for {
		if e := ctx.Err(); e != nil {
			return domain.HAStatus{Subsystem: domain.SubsystemStatus{State: "UNKNOWN", ReasonCode: "M5_STATUS_STALE"}}, e
		}
		if b.mu.TryLock() {
			break
		}
		if !waitMonitor(ctx, 10*time.Millisecond) {
			return domain.HAStatus{Subsystem: domain.SubsystemStatus{State: "UNKNOWN", ReasonCode: "M5_STATUS_STALE"}}, ctx.Err()
		}
	}
	defer b.mu.Unlock()
	out := domain.HAStatus{Groups: []domain.VRRPGroupStatus{}, Subsystem: domain.SubsystemStatus{State: "DISABLED"}}
	if b.uncertain {
		out.Subsystem.State, out.Subsystem.ReasonCode = "UNKNOWN", ns.ErrRecovery
		return out, haError("STATUS", ns.ErrRecovery)
	}
	if !b.loaded {
		return out, nil
	}
	a, e := b.load(b.active)
	if e == nil {
		out, e = b.verify(ctx, a)
	}
	if e != nil {
		out.Subsystem = domain.SubsystemStatus{Configured: b.active.WasEnabled, State: "UNKNOWN", ReasonCode: "M5_STATUS_STALE"}
		out.Groups = []domain.VRRPGroupStatus{}
	}
	return out, e
}

func vipSet(c domain.Config) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if haEnabled(c) {
		for _, g := range c.NetworkServices.HA.Groups {
			for _, vip := range g.Addresses {
				p, e := netip.ParsePrefix(vip)
				if e == nil {
					out[p.Addr()] = true
				}
			}
		}
	}
	return out
}
func (b *Backend) available(ctx context.Context, target, old domain.Config) error {
	k, e := b.opts.Kernel.Observe(ctx)
	if e != nil {
		return e
	}
	want := vipSet(target)
	owned := map[resources.Address]bool{}
	if haEnabled(old) {
		interfaces := map[string]string{}
		for _, iface := range old.Interfaces {
			interfaces[iface.ID] = iface.SystemName
		}
		for _, group := range old.NetworkServices.HA.Groups {
			for _, link := range k.Links {
				if link.Name == interfaces[group.InterfaceID] {
					for _, prefix := range group.Addresses {
						owned[resources.Address{IfIndex: link.Index, Prefix: prefix}] = true
					}
				}
			}
		}
	}
	for _, addr := range k.Addresses {
		p, e := netip.ParsePrefix(addr.Prefix)
		if e != nil {
			return statusError()
		}
		if want[p.Addr()] && !owned[addr] {
			return haError("PREPARE", ns.ErrConflict)
		}
	}
	return nil
}
func (b *Backend) retiredAbsent(ctx context.Context, current domain.Config, scopes ...domain.Config) error {
	want, retained := map[netip.Addr]bool{}, vipSet(current)
	for _, c := range scopes {
		for ip := range vipSet(c) {
			if !retained[ip] {
				want[ip] = true
			}
		}
	}
	if len(want) == 0 {
		return ctx.Err()
	}
	k, e := b.opts.Kernel.Observe(ctx)
	if e != nil {
		return e
	}
	for _, addr := range k.Addresses {
		p, e := netip.ParsePrefix(addr.Prefix)
		if e != nil || want[p.Addr()] {
			return haError("VERIFY", "M5_VIP_NOT_WITHDRAWN")
		}
	}
	return ctx.Err()
}
func (b *Backend) waitAbsent(ctx context.Context, scopes ...domain.Config) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		if e := b.retiredAbsent(ctx, domain.Config{}, scopes...); e == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return haError("QUIESCE", "M5_VIP_NOT_WITHDRAWN")
		case <-time.After(50 * time.Millisecond):
		}
	}
}
