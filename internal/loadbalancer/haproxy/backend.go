package haproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/loadbalancer"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const ProfileUbuntu28 = "ubuntu-24.04-haproxy-2.8"

type ProfileVerifier interface{ Verify(context.Context) error }
type GuardVerifier interface {
	VerifyClosed(context.Context, ns.Prepared) error
}
type Options struct {
	Runner           ex.Runner
	Services         ex.ServiceManager
	Artifacts        *state.ArtifactStore
	Secrets          ex.SecretResolver
	Clock            ns.Clock
	Publisher        Publication
	Runtime          RuntimeReader
	Installed        ProfileVerifier
	Journal          *state.Journal
	Guard            GuardVerifier
	Profile          string
	RuntimeDirectory string // fixed by installation; not exposed in Candidate
	ListenCheck      func(context.Context, domain.Config, domain.Config) error
}
type pending struct {
	handle    ns.Prepared
	expires   int64
	attempted bool
	oldPID    int
}
type loaded struct {
	snapshot ns.Snapshot
	config   domain.Config
	raw      []byte
	secrets  []SecretBlob
}
type Backend struct {
	mu                sync.Mutex
	opts              Options
	active            ns.Snapshot
	loaded, uncertain bool
	prepared          map[string]*pending
}

var _ loadbalancer.LoadBalancerBackend = (*Backend)(nil)

func NewHAProxyBackend(o Options) (*Backend, error) {
	if o.Profile != ProfileUbuntu28 || o.Runner == nil || o.Services == nil || o.Artifacts == nil || o.Secrets == nil || o.Clock == nil || o.Publisher == nil || o.Runtime == nil || o.Installed == nil || o.Journal == nil || o.Guard == nil || !filepath.IsAbs(o.Journal.Path) {
		return nil, backendError("CONSTRUCT", ns.ErrUnsupported, nil)
	}
	if o.RuntimeDirectory != "" && (!safeFile(o.RuntimeDirectory) || len(o.RuntimeDirectory+"/admin.sock") > 100) {
		return nil, backendError("CONSTRUCT", ns.ErrValidation, nil)
	}
	return &Backend{opts: o, prepared: map[string]*pending{}}, nil // no IO
}
func backendError(phase, code string, cause error) error {
	return &ns.AdapterError{Subsystem: "load_balancer", Phase: phase, Code: code, Cause: cause}
}
func clone(s ns.Snapshot) ns.Snapshot { s.Artifacts = slices.Clone(s.Artifacts); return s }
func digest(s ns.Snapshot) string     { s.Digest = ""; raw, _ := json.Marshal(s); return state.Digest(raw) }
func snapshot(p ns.Prepared, on bool) ns.Snapshot {
	return ns.Snapshot{Subsystem: p.Subsystem, Digest: p.Digest, Generation: p.Generation, Artifacts: slices.Clone(p.Artifacts), WasEnabled: on}
}
func asPrepared(s ns.Snapshot) ns.Prepared {
	return ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: slices.Clone(s.Artifacts)}
}
func absent() ns.Snapshot {
	s := ns.Snapshot{Subsystem: "load_balancer"}
	s.Digest = digest(s)
	return s
}
func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("M5_FIELD_INVALID: trailing artifact data")
	}
	return nil
}
func (b *Backend) manifest() string {
	return filepath.Join(b.opts.Artifacts.Root, "active-haproxy.json")
}

func (b *Backend) syntax(ctx context.Context, ref ns.ArtifactRef) error {
	path, e := b.opts.Artifacts.Path(ref)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, e := b.opts.Runner.Run(ctx, ex.Command{Tool: ex.HAProxy, Phase: ex.Prepare, Args: []string{"-c", "-q", "-f", path}, SecretOutput: true})
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr || len(bytes.TrimSpace(r.Stderr)) != 0 || len(bytes.TrimSpace(r.Stdout)) != 0 {
		return backendError("PREPARE", "M5_SYNTAX_REJECTED", nil)
	}
	return nil
}
func (b *Backend) Prepare(ctx context.Context, c domain.Config, g ns.Generation) (ns.Prepared, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if g == 0 || b.uncertain || (b.loaded && g < b.active.Generation) || len((config.Validator{}).Validate(c)) > 0 {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrValidation, nil)
	}
	// Clone through the exact stored intent; caller mutations cannot alter a
	// staged configuration or a later apply/rollback decision.
	intent, e := json.Marshal(c)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrValidation, nil)
	}
	var copy domain.Config
	if e = decode(intent, &copy); e != nil {
		return ns.Prepared{}, e
	}
	if b.opts.ListenCheck != nil && enabled(copy) {
		var previous domain.Config
		if b.loaded && b.active.WasEnabled {
			a, err := b.load(b.active)
			if err != nil {
				return ns.Prepared{}, err
			}
			clearBlobs(a.secrets)
			previous = a.config
		}
		if err := b.opts.ListenCheck(ctx, previous, copy); err != nil {
			return ns.Prepared{}, err
		}
	}
	blobs, e := b.resolve(ctx, copy)
	if e != nil {
		return ns.Prepared{}, e
	}
	defer clearBlobs(blobs)
	bindings, e := b.bindings(copy, g, blobs)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", "M5_SECRET_UNAVAILABLE", nil)
	}
	raw, e := Render(copy, bindings)
	if e != nil {
		return ns.Prepared{}, e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnsupported, nil)
	}
	secrets, e := json.Marshal(blobs)
	if e != nil {
		return ns.Prepared{}, e
	}
	defer clear(secrets)
	if len(secrets) > state.MaxArtifactBytes {
		return ns.Prepared{}, backendError("PREPARE", "M5_OUTPUT_LIMIT", nil)
	}
	// Stage only immutable files. No active config, socket, daemon or firewall
	// changes occur during preflight.
	if e = b.opts.Publisher.Stage(blobs); e != nil {
		return ns.Prepared{}, backendError("PREPARE", "M5_SECRET_UNAVAILABLE", nil)
	}
	refs := make([]ns.ArtifactRef, 0, 3)
	for _, a := range []struct {
		name string
		raw  []byte
	}{{"haproxy", raw}, {"lb_intent", intent}, {"lb_secrets", secrets}} {
		ref, e := b.opts.Artifacts.Put(a.name, a.raw)
		if e != nil {
			return ns.Prepared{}, backendError("PREPARE", ns.ErrUnavailable, nil)
		}
		refs = append(refs, ref)
	}
	if enabled(copy) {
		if e = b.syntax(ctx, refs[0]); e != nil {
			return ns.Prepared{}, e
		}
	}
	s := ns.Snapshot{Subsystem: "load_balancer", Generation: g, WasEnabled: enabled(copy), Artifacts: refs}
	s.Digest = digest(s)
	if b.loaded && g == b.active.Generation && s.Digest != b.active.Digest {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrConflict, nil)
	}
	now := b.opts.Clock.BoottimeNS()
	if now < 0 {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnavailable, nil)
	}
	for k, p := range b.prepared {
		if now >= p.expires {
			delete(b.prepared, k)
		}
	}
	if len(b.prepared) >= 8 && b.prepared[s.Digest] == nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrConflict, nil)
	}
	p := asPrepared(s)
	b.prepared[p.Digest] = &pending{handle: p, expires: now + int64(5*time.Minute)}
	p.Artifacts = slices.Clone(p.Artifacts)
	return p, nil
}
func (b *Backend) load(s ns.Snapshot) (loaded, error) {
	out := loaded{snapshot: clone(s)}
	if reflect.DeepEqual(s, absent()) {
		return out, nil
	}
	if s.Subsystem != "load_balancer" || s.Generation == 0 || s.Digest != digest(s) || len(s.Artifacts) != 3 {
		return out, backendError("ARTIFACT", ns.ErrRecovery, nil)
	}
	var raws [][]byte
	for i, suffix := range []string{".haproxy", ".lb_intent", ".lb_secrets"} {
		if !strings.HasSuffix(s.Artifacts[i].RelativePath, suffix) {
			return out, backendError("ARTIFACT", ns.ErrRecovery, nil)
		}
		raw, e := b.opts.Artifacts.Read(s.Artifacts[i])
		if e != nil {
			return out, backendError("ARTIFACT", ns.ErrRecovery, nil)
		}
		raws = append(raws, raw)
	}
	defer clear(raws[2])
	if decode(raws[1], &out.config) != nil || decode(raws[2], &out.secrets) != nil || enabled(out.config) != s.WasEnabled {
		clearBlobs(out.secrets)
		return out, backendError("ARTIFACT", ns.ErrRecovery, nil)
	}
	bindings, e := b.bindings(out.config, s.Generation, out.secrets)
	if e != nil {
		clearBlobs(out.secrets)
		return out, backendError("ARTIFACT", "M5_SECRET_UNAVAILABLE", nil)
	}
	want, e := Render(out.config, bindings)
	if e != nil || !bytes.Equal(want, raws[0]) {
		clearBlobs(out.secrets)
		return out, backendError("ARTIFACT", ns.ErrRecovery, nil)
	}
	out.raw = raws[0]
	return out, nil
}
func (b *Backend) Snapshot(ctx context.Context) (ns.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uncertain {
		return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrRecovery, nil)
	}
	if !b.loaded {
		if e := b.opts.Installed.Verify(ctx); e != nil {
			return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrUnsupported, nil)
		}
		raw, e := state.ReadPrivate(b.manifest(), 64<<10, false)
		if errors.Is(e, os.ErrNotExist) {
			svc, e := b.opts.Services.Inspect(ctx, ex.HAProxyService)
			if e != nil || !svc.Loaded || svc.Active || svc.PID != 0 {
				return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrConflict, nil)
			}
			b.active = absent()
		} else if e != nil || decode(raw, &b.active) != nil {
			return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrRecovery, nil)
		}
		b.loaded = true
	}
	a, e := b.load(b.active)
	if e != nil {
		return ns.Snapshot{}, e
	}
	defer clearBlobs(a.secrets)
	if _, e = b.verify(ctx, a, 0); e != nil {
		return ns.Snapshot{}, e
	}
	return clone(b.active), nil
}
func (b *Backend) authorize(ctx context.Context, a loaded, restore bool) error {
	r, ok, e := b.opts.Journal.Load()
	if e != nil || !ok || r.Phase == "PREPARED" || r.Phase == "FINALIZED" {
		return backendError("PROVENANCE", ns.ErrConflict, nil)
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
			return backendError("PROVENANCE", ns.ErrConflict, nil)
		}
	} else {
		if r.Phase != "LEGACY_APPLIED" {
			return backendError("PROVENANCE", ns.ErrConflict, nil)
		}
		for _, p := range r.Prepared {
			if reflect.DeepEqual(p, asPrepared(a.snapshot)) {
				matched = true
			}
		}
		if uint64(a.snapshot.Generation) != r.TargetGeneration || ns.ConfigDigest(a.config) != ns.ConfigDigest(r.TargetConfig) {
			matched = false
		}
		previousMatches := false
		for _, s := range r.Previous {
			if reflect.DeepEqual(s, b.active) {
				previousMatches = true
			}
		}
		if !previousMatches {
			matched = false
		}
		if b.active.Generation != 0 {
			previous, e := b.load(b.active)
			if e != nil {
				return e
			}
			if !previousSnapshotMatches(previous, r) {
				matched = false
			}
			clearBlobs(previous.secrets)
		}
	}
	if !matched {
		return backendError("PROVENANCE", ns.ErrConflict, nil)
	}
	if e = b.opts.Guard.VerifyClosed(ctx, r.GuardClosed); e != nil {
		return backendError("PROVENANCE", ns.ErrConflict, nil)
	}
	return nil
}

func previousSnapshotMatches(a loaded, r state.ActivationRecord) bool {
	if !enabled(r.PreviousConfig) && !a.snapshot.WasEnabled && uint64(a.snapshot.Generation) <= r.PreviousGeneration {
		return true
	}
	return uint64(a.snapshot.Generation) == r.PreviousGeneration && ns.ConfigDigest(a.config) == ns.ConfigDigest(r.PreviousConfig)
}
func (b *Backend) preparedValue(p ns.Prepared) (*pending, loaded, error) {
	v := b.prepared[p.Digest]
	now := b.opts.Clock.BoottimeNS()
	if !b.loaded || v == nil || !reflect.DeepEqual(v.handle, p) || now < 0 || now >= v.expires {
		return nil, loaded{}, backendError("APPLY", ns.ErrConflict, nil)
	}
	// WasEnabled is derived from the sealed intent, never from caller input.
	if len(p.Artifacts) != 3 {
		return nil, loaded{}, backendError("APPLY", ns.ErrConflict, nil)
	}
	raw, e := b.opts.Artifacts.Read(p.Artifacts[1])
	if e != nil {
		return nil, loaded{}, e
	}
	var c domain.Config
	if decode(raw, &c) != nil {
		return nil, loaded{}, backendError("APPLY", ns.ErrRecovery, nil)
	}
	a, e := b.load(snapshot(p, enabled(c)))
	return v, a, e
}
func (b *Backend) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, a, e := b.preparedValue(p)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	defer clearBlobs(a.secrets)
	if b.uncertain {
		return ns.ApplyReceipt{}, backendError("APPLY", ns.ErrRecovery, nil)
	}
	if e = b.authorize(ctx, a, false); e != nil {
		return ns.ApplyReceipt{}, e
	}
	if a.snapshot.Digest == b.active.Digest {
		if _, e = b.verify(ctx, a, 0); e != nil {
			return ns.ApplyReceipt{}, e
		}
		v.attempted = true
		return ns.ApplyReceipt{Subsystem: "load_balancer", Digest: p.Digest, Generation: p.Generation}, nil
	}
	old, e := b.load(b.active)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	defer clearBlobs(old.secrets)
	if b.opts.ListenCheck != nil {
		if err := b.opts.ListenCheck(ctx, old.config, a.config); err != nil {
			return ns.ApplyReceipt{}, err
		}
	}
	before, e := b.verify(ctx, old, 0)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	v.oldPID = before.Info.PID
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return ns.ApplyReceipt{}, backendError("APPLY", ns.ErrUnsupported, nil)
	}
	if e = b.opts.Publisher.Stage(a.secrets); e != nil {
		return ns.ApplyReceipt{}, backendError("APPLY", "M5_SECRET_UNAVAILABLE", nil)
	}
	if a.snapshot.WasEnabled {
		if e = b.syntax(ctx, p.Artifacts[0]); e != nil {
			return ns.ApplyReceipt{}, e
		}
	}
	v.attempted = true
	b.uncertain = true
	if e = b.opts.Publisher.Publish(a.raw); e != nil {
		return ns.ApplyReceipt{}, backendError("APPLY", "M5_APPLY_FAILED", nil)
	}
	if e = b.control(ctx, a.snapshot.WasEnabled); e != nil {
		return ns.ApplyReceipt{}, e
	}
	return ns.ApplyReceipt{Subsystem: "load_balancer", Digest: p.Digest, Generation: p.Generation, Changed: true}, nil
}
func (b *Backend) control(ctx context.Context, on bool) error {
	s, e := b.opts.Services.Inspect(ctx, ex.HAProxyService)
	if e != nil || !s.Loaded {
		return backendError("APPLY", ns.ErrUnavailable, nil)
	}
	action := ex.Stop
	if on {
		action = ex.Start
		if s.Active {
			action = ex.Reload
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if e = b.opts.Services.Ensure(ctx, ex.HAProxyService, action); e != nil {
		return backendError("APPLY", "M5_APPLY_FAILED", nil)
	}
	return nil
}
func (b *Backend) verify(ctx context.Context, a loaded, oldPID int) (Observation, error) {
	var out Observation
	s, e := b.opts.Services.Inspect(ctx, ex.HAProxyService)
	if e != nil || !s.Loaded {
		return out, backendError("VERIFY", ns.ErrUnavailable, nil)
	}
	if len(a.raw) > 0 {
		if e = b.opts.Publisher.Verify(a.raw); e != nil {
			return out, backendError("VERIFY", "M5_VERIFY_FAILED", nil)
		}
	}
	if !a.snapshot.WasEnabled {
		if s.Active || s.PID != 0 {
			return out, backendError("VERIFY", "M5_VERIFY_FAILED", nil)
		}
		return out, nil
	}
	if !s.Active || s.PID <= 0 {
		return out, backendError("VERIFY", "M5_VERIFY_FAILED", nil)
	}
	out, e = b.opts.Runtime.Observe(ctx, a.config)
	if e != nil || oldPID > 0 && out.Info.PID == oldPID {
		return out, backendError("VERIFY", "M5_VERIFY_FAILED", nil)
	}
	if _, e = MapStatus(a.config, a.snapshot.Generation, out, b.opts.Clock.Now()); e != nil {
		return out, backendError("VERIFY", "M5_VERIFY_FAILED", nil)
	}
	return out, nil
}
func (b *Backend) wait(ctx context.Context, a loaded, oldPID int) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		if _, e := b.verify(ctx, a, oldPID); e == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return backendError("VERIFY", "M5_TIMEOUT", nil)
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func (b *Backend) accept(s ns.Snapshot) error {
	raw, _ := json.Marshal(s)
	if e := state.AtomicPrivate(b.manifest(), raw); e != nil {
		return backendError("PUBLISH", ns.ErrRecovery, nil)
	}
	b.active = clone(s)
	b.loaded = true
	b.uncertain = false
	for k, p := range b.prepared {
		if p.handle.Generation < s.Generation || p.handle.Generation == s.Generation && k != s.Digest {
			delete(b.prepared, k)
		}
	}
	return nil
}
func (b *Backend) Verify(ctx context.Context, p ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, a, e := b.preparedValue(p)
	if e != nil {
		return e
	}
	defer clearBlobs(a.secrets)
	if !v.attempted {
		return backendError("VERIFY", ns.ErrConflict, nil)
	}
	oldPID := v.oldPID
	if b.active.Digest == p.Digest && !b.uncertain {
		oldPID = 0
	}
	if e = b.wait(ctx, a, oldPID); e != nil {
		return e
	}
	return b.accept(a.snapshot)
}
func (b *Backend) Restore(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, e := b.load(s)
	if e != nil {
		return e
	}
	defer clearBlobs(a.secrets)
	if e = b.authorize(ctx, a, true); e != nil {
		return e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return backendError("RESTORE", ns.ErrUnsupported, nil)
	}
	if e = b.opts.Publisher.Stage(a.secrets); e != nil {
		return backendError("RESTORE", "M5_SECRET_UNAVAILABLE", nil)
	}
	if a.snapshot.WasEnabled {
		if e = b.syntax(ctx, s.Artifacts[0]); e != nil {
			return e
		}
	}
	if len(a.raw) == 0 {
		a.raw = []byte("# M5 disabled\nglobal\n  maxconn 1\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n")
	}
	b.uncertain = true
	if e = b.opts.Publisher.Publish(a.raw); e != nil {
		return backendError("RESTORE", "M5_APPLY_FAILED", nil)
	}
	if e = b.control(ctx, s.WasEnabled); e != nil {
		return e
	}
	if e = b.wait(ctx, a, 0); e != nil {
		return e
	}
	return b.accept(s)
}

// VerifyActive checks the sealed active generation independently of a Prepare
// ticket. Health of an individual backend is reported by Status.
func (b *Backend) VerifyActive(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uncertain || !b.loaded || !reflect.DeepEqual(b.active, s) {
		return backendError("RECONCILE", ns.ErrRecovery, nil)
	}
	if err := b.opts.Installed.Verify(ctx); err != nil {
		return err
	}
	active, err := b.load(s)
	if err != nil {
		return err
	}
	defer clearBlobs(active.secrets)
	service, err := b.opts.Services.Inspect(ctx, ex.HAProxyService)
	if err != nil || !service.Loaded {
		return backendError("RECONCILE", ns.ErrUnavailable, err)
	}
	if !service.Active || service.PID <= 0 || b.opts.Publisher.Verify(active.raw) != nil {
		return backendError("RECONCILE", "M5_CONFIG_DRIFT", nil)
	}
	return nil
}
func (b *Backend) Status(ctx context.Context) (domain.LoadBalancerStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out domain.LoadBalancerStatus
	if !b.loaded || b.uncertain {
		return out, backendError("STATUS", ns.ErrRecovery, nil)
	}
	a, e := b.load(b.active)
	if e != nil {
		return out, e
	}
	defer clearBlobs(a.secrets)
	o, e := b.verify(ctx, a, 0)
	if e != nil {
		return out, e
	}
	if !a.snapshot.WasEnabled {
		out.Subsystem = domain.SubsystemStatus{State: "DISABLED", ReasonCode: "NOT_CONFIGURED"}
		return out, nil
	}
	return MapStatus(a.config, a.snapshot.Generation, o, b.opts.Clock.Now())
}
