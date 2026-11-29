package frr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/routing"
)

const (
	ProfileUbuntu844 = "ubuntu-24.04-frr-8.4.4"
	configDir        = "/etc/ngfw/network-services/active/routing"
	socketDir        = "/run/frr"
	reloadDir        = "/run/ngfw-m5/frr-reload"
)

type ConfigPublisher interface{ Publish([]byte) error }

// ProfileVerifier proves the installed unit, package/tools and permissions. It
// is invoked during explicit preflight, never by construction or a status poll.
type ProfileVerifier interface{ Verify(context.Context) error }
type Options struct {
	Runner    ex.Runner
	Services  ex.ServiceManager
	Artifacts *state.ArtifactStore
	Secrets   ex.SecretResolver
	Observer  resources.KernelObserver
	Clock     ns.Clock
	Publisher ConfigPublisher
	Installed ProfileVerifier
	Profile   string
}
type pending struct {
	handle    ns.Prepared
	intent    domain.Config
	expires   int64
	enabled   bool
	attempted bool
}
type accepted struct {
	snapshot ns.Snapshot
	intent   domain.Config
}
type Backend struct {
	mu        sync.Mutex
	opts      Options
	loaded    bool
	active    *accepted
	prepared  map[string]*pending
	uncertain bool
	reserved  *ns.ArtifactRef
	suspended bool
}

var _ routing.RoutingBackend = (*Backend)(nil)

func NewFRRBackend(o Options) (*Backend, error) {
	if o.Profile != ProfileUbuntu844 || o.Runner == nil || o.Services == nil || o.Artifacts == nil || o.Secrets == nil || o.Observer == nil || o.Clock == nil || o.Publisher == nil || o.Installed == nil {
		return nil, backendError("CONSTRUCT", ns.ErrUnsupported, nil)
	}
	return &Backend{opts: o, prepared: map[string]*pending{}}, nil
}
func backendError(phase, code string, cause error) error {
	return &ns.AdapterError{Subsystem: "routing", Phase: phase, Code: code, Cause: cause}
}
func routingEnabled(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.Routing != nil && c.NetworkServices.Routing.Enabled
}
func cloneConfig(c domain.Config) (domain.Config, error) {
	raw, e := json.Marshal(c)
	if e != nil {
		return domain.Config{}, e
	}
	var out domain.Config
	e = json.Unmarshal(raw, &out)
	return out, e
}
func cloneSnapshot(s ns.Snapshot) ns.Snapshot { s.Artifacts = slices.Clone(s.Artifacts); return s }
func preparedSnapshot(p ns.Prepared, enabled bool) ns.Snapshot {
	return ns.Snapshot{Subsystem: p.Subsystem, Digest: p.Digest, Generation: p.Generation, Artifacts: slices.Clone(p.Artifacts), WasEnabled: enabled}
}
func snapshotDigest(s ns.Snapshot) string {
	s.Digest = ""
	raw, _ := json.Marshal(s)
	return state.Digest(raw)
}

func (b *Backend) Prepare(ctx context.Context, c domain.Config, generation ns.Generation) (ns.Prepared, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if generation == 0 || b.uncertain || (b.active != nil && generation < b.active.snapshot.Generation) {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrConflict, nil)
	}
	copy, e := cloneConfig(c)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrValidation, e)
	}
	if b.active != nil && b.active.snapshot.Generation == generation && !reflect.DeepEqual(copy, b.active.intent) {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrConflict, nil)
	}
	if issues := (config.Validator{}).Validate(copy); len(issues) > 0 {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrValidation, nil)
	}
	bindings := RenderBindings{Auth: map[string][]byte{}}
	// Resolve each purpose separately: the same reference cannot silently reuse
	// weaker BGP key validation for an OSPF key.
	if routingEnabled(copy) {
		r := copy.NetworkServices.Routing
		resolve := func(ref string, purpose ex.SecretPurpose) error {
			if ref == "" {
				return nil
			}
			material, e := b.opts.Secrets.Resolve(ctx, ref, purpose)
			if e != nil || material.Reference != ref || state.Digest(material.Bytes) != material.SHA256 {
				return backendError("PREPARE", "M5_SECRET_UNAVAILABLE", e)
			}
			bindings.Auth[ref] = bytes.Clone(material.Bytes)
			return nil
		}
		if r.OSPF != nil {
			for _, i := range r.OSPF.Interfaces {
				if e = resolve(i.AuthSecretRef, ex.OSPFKey); e != nil {
					return ns.Prepared{}, e
				}
			}
		}
		if r.BGP != nil {
			for _, n := range r.BGP.Neighbors {
				if e = resolve(n.AuthSecretRef, ex.BGPKey); e != nil {
					return ns.Prepared{}, e
				}
			}
		}
	}
	defer func() {
		for _, secret := range bindings.Auth {
			clear(secret)
		}
	}()
	raw, e := Render(copy, bindings)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrValidation, e)
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnsupported, e)
	}
	ref, e := b.opts.Artifacts.Put("frr", raw)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnavailable, e)
	}
	path, _ := b.opts.Artifacts.Path(ref)
	result, e := b.opts.Runner.Run(ctx, ex.Command{Tool: ex.VTYSH, Phase: ex.Prepare, Args: []string{"--config_dir", configDir, "-C", "-f", path}, SecretOutput: true})
	if e != nil || result.ExitCode != 0 || result.Truncated || result.HadStderr || len(bytes.TrimSpace(result.Stdout)) != 0 {
		return ns.Prepared{}, backendError("PREPARE", "M5_SYNTAX_REJECTED", e)
	}
	intent, _ := json.Marshal(copy)
	iref, e := b.opts.Artifacts.Put("frr_intent", intent)
	if e != nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnavailable, e)
	}
	s := ns.Snapshot{Subsystem: "routing", Generation: generation, WasEnabled: routingEnabled(copy), Artifacts: []ns.ArtifactRef{ref, iref}}
	s.Digest = snapshotDigest(s)
	p := ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: slices.Clone(s.Artifacts)}
	now := b.opts.Clock.BoottimeNS()
	if now < 0 {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrUnavailable, nil)
	}
	for key, old := range b.prepared {
		if now >= old.expires {
			delete(b.prepared, key)
		}
	}
	if len(b.prepared) >= 8 && b.prepared[p.Digest] == nil {
		return ns.Prepared{}, backendError("PREPARE", ns.ErrConflict, nil)
	}
	b.prepared[p.Digest] = &pending{handle: p, intent: copy, enabled: s.WasEnabled, expires: now + int64(5*time.Minute)}
	out := p
	out.Artifacts = slices.Clone(p.Artifacts)
	return out, nil
}

func (b *Backend) readSnapshot(s ns.Snapshot) (*accepted, error) {
	if s.Subsystem != "routing" || s.Digest != snapshotDigest(s) || (len(s.Artifacts) != 2 && (s.WasEnabled || s.Generation != 0 || len(s.Artifacts) != 0)) {
		return nil, backendError("SNAPSHOT", ns.ErrRecovery, nil)
	}
	if len(s.Artifacts) == 0 {
		return &accepted{snapshot: cloneSnapshot(s)}, nil
	}
	if !strings.HasSuffix(s.Artifacts[0].RelativePath, ".frr") || !strings.HasSuffix(s.Artifacts[1].RelativePath, ".frr_intent") {
		return nil, backendError("SNAPSHOT", ns.ErrRecovery, nil)
	}
	if _, e := b.opts.Artifacts.Read(s.Artifacts[0]); e != nil {
		return nil, backendError("SNAPSHOT", ns.ErrRecovery, e)
	}
	raw, e := b.opts.Artifacts.Read(s.Artifacts[1])
	if e != nil {
		return nil, backendError("SNAPSHOT", ns.ErrRecovery, e)
	}
	var c domain.Config
	if e = json.Unmarshal(raw, &c); e != nil || routingEnabled(c) != s.WasEnabled {
		return nil, backendError("SNAPSHOT", ns.ErrRecovery, e)
	}
	return &accepted{snapshot: cloneSnapshot(s), intent: c}, nil
}
func (b *Backend) manifestPath() string {
	return filepath.Join(b.opts.Artifacts.Root, "active-routing.json")
}
func (b *Backend) Snapshot(ctx context.Context) (ns.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.uncertain {
		return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrRecovery, nil)
	}
	if b.loaded && b.active != nil {
		return cloneSnapshot(b.active.snapshot), nil
	}
	if e := b.opts.Installed.Verify(ctx); e != nil {
		return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrUnsupported, e)
	}
	raw, e := state.ReadPrivate(b.manifestPath(), 64<<10, false)
	var a *accepted
	if errors.Is(e, os.ErrNotExist) {
		svc, e := b.opts.Services.Inspect(ctx, ex.FRRService)
		if e != nil || !svc.Loaded || svc.Active || svc.PID != 0 {
			return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrConflict, e)
		}
		s := ns.Snapshot{Subsystem: "routing"}
		s.Digest = snapshotDigest(s)
		a = &accepted{snapshot: s}
	} else if e != nil {
		return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrRecovery, e)
	} else {
		var s ns.Snapshot
		if e = json.Unmarshal(raw, &s); e != nil {
			return ns.Snapshot{}, backendError("SNAPSHOT", ns.ErrRecovery, e)
		}
		a, e = b.readSnapshot(s)
		if e != nil {
			return ns.Snapshot{}, e
		}
	}
	b.active = a
	b.loaded = true
	return cloneSnapshot(a.snapshot), nil
}
func (b *Backend) checkPrepared(p ns.Prepared) (*pending, error) {
	now := b.opts.Clock.BoottimeNS()
	prepared := b.prepared[p.Digest]
	if !b.loaded || prepared == nil || !reflect.DeepEqual(prepared.handle, p) || now < 0 || now >= prepared.expires {
		return nil, backendError("APPLY", ns.ErrConflict, nil)
	}
	if _, e := b.readSnapshot(preparedSnapshot(p, prepared.enabled)); e != nil {
		return nil, e
	}
	return prepared, nil
}
func (b *Backend) verifyConfig(ctx context.Context, ref ns.ArtifactRef) error {
	ref, e := b.liveArtifact(ctx, ref, ex.Verify)
	if e != nil {
		return e
	}
	path, e := b.opts.Artifacts.Path(ref)
	if e != nil {
		return e
	}
	r, e := b.opts.Runner.Run(ctx, ex.Command{Tool: ex.FRRReload, Phase: ex.Verify, Args: []string{"--test", "--stdout", "--log-level", "error", "--bindir", "/usr/bin", "--confdir", configDir, "--rundir", reloadDir, "--vty_socket", socketDir, path}, SecretOutput: true})
	// An exit of zero still needs an empty routing delta. FRR 8.4's vtysh
	// initializes the displayed domainname from UTS even after a reload
	// removed the CLI directive. It is unrelated to the owned routing intent.
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr || !verifiedDelta(r.Stdout) {
		return backendError("VERIFY", "M5_VERIFY_FAILED", e)
	}
	return nil
}

func verifiedDelta(raw []byte) bool {
	delta := strings.TrimSpace(string(raw))
	if delta == "" {
		return true
	}
	if !strings.HasPrefix(delta, "Lines To Delete\n===============\nno domainname ") {
		return false
	}
	rawDomain, err := os.ReadFile("/proc/sys/kernel/domainname")
	return err == nil && inheritedDomainDelta(delta, strings.TrimSpace(string(rawDomain)))
}

func inheritedDomainDelta(delta, domain string) bool {
	return domain != "" && domain != "(none)" && !strings.ContainsAny(domain, " \t\r\n\x00") &&
		delta == "Lines To Delete\n===============\nno domainname "+domain
}
func (b *Backend) Apply(ctx context.Context, p ns.Prepared) (ns.ApplyReceipt, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	target, e := b.checkPrepared(p)
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	if !b.uncertain && b.active != nil && b.active.snapshot.Digest == p.Digest {
		if e = b.verifyTarget(ctx, b.active.snapshot); e != nil {
			return ns.ApplyReceipt{}, e
		}
		target.attempted = true
		return ns.ApplyReceipt{Subsystem: "routing", Digest: p.Digest, Generation: p.Generation}, nil
	}
	raw, e := b.opts.Artifacts.Read(p.Artifacts[0])
	if e != nil {
		return ns.ApplyReceipt{}, e
	}
	svc, e := b.opts.Services.Inspect(ctx, ex.FRRService)
	if e != nil || !svc.Loaded {
		return ns.ApplyReceipt{}, backendError("APPLY", ns.ErrUnavailable, e)
	}
	if svc.Active && b.active != nil && b.active.snapshot.WasEnabled {
		ref := b.active.snapshot.Artifacts[0]
		if b.reserved != nil {
			ref = *b.reserved
		}
		if e = b.verifyConfig(ctx, ref); e != nil {
			return ns.ApplyReceipt{}, e
		}
	}
	target.attempted = true
	b.uncertain = true // remains true on any partial mutation until compensation
	if e = b.opts.Publisher.Publish(raw); e != nil {
		return ns.ApplyReceipt{}, backendError("APPLY", "M5_APPLY_FAILED", e)
	}
	if target.enabled {
		if !svc.Active {
			if e = b.opts.Services.Ensure(ctx, ex.FRRService, ex.Start); e != nil {
				return ns.ApplyReceipt{}, e
			}
		}
		if e = b.reload(ctx, p.Artifacts[0], ex.Apply); e != nil {
			return ns.ApplyReceipt{}, e
		}
	} else {
		if e = b.opts.Services.Ensure(ctx, ex.FRRService, ex.Stop); e != nil {
			return ns.ApplyReceipt{}, e
		}
	}
	return ns.ApplyReceipt{Subsystem: "routing", Digest: p.Digest, Generation: p.Generation, Changed: true}, nil
}
func (b *Backend) verifyTarget(ctx context.Context, s ns.Snapshot) error {
	svc, e := b.opts.Services.Inspect(ctx, ex.FRRService)
	if e != nil || !svc.Loaded {
		return backendError("VERIFY", ns.ErrUnavailable, e)
	}
	if !s.WasEnabled {
		if svc.Active || svc.PID != 0 {
			return backendError("VERIFY", "M5_VERIFY_FAILED", nil)
		}
		return nil
	}
	if !svc.Active || svc.PID <= 0 {
		return backendError("VERIFY", "M5_VERIFY_FAILED", nil)
	}
	return b.verifyConfig(ctx, s.Artifacts[0])
}
func (b *Backend) accept(a *accepted) error {
	raw, e := json.Marshal(a.snapshot)
	if e != nil {
		return e
	}
	if e = state.AtomicPrivate(b.manifestPath(), raw); e != nil {
		return backendError("PUBLISH", ns.ErrRecovery, e)
	}
	b.active = a
	b.loaded = true
	b.uncertain = false
	b.reserved = nil
	b.suspended = false
	for digest, p := range b.prepared {
		if p.handle.Generation < a.snapshot.Generation || (p.handle.Generation == a.snapshot.Generation && digest != a.snapshot.Digest) {
			delete(b.prepared, digest)
		}
	}
	return nil
}
func (b *Backend) Verify(ctx context.Context, p ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	target, e := b.checkPrepared(p)
	if e != nil {
		return e
	}
	if !target.attempted {
		return backendError("VERIFY", ns.ErrConflict, nil)
	}
	s := preparedSnapshot(p, target.enabled)
	if e = b.verifyTarget(ctx, s); e != nil {
		return e
	}
	return b.accept(&accepted{snapshot: s, intent: target.intent})
}

// VerifyActive is the periodic desired-config check. Accepted artifacts remain
// valid after Prepare's five-minute TTL; protocol health is read separately.
func (b *Backend) VerifyActive(ctx context.Context, s ns.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !b.mu.TryLock() {
		return backendError("RECONCILE", "M5_STATUS_BUSY", nil)
	}
	defer b.mu.Unlock()
	if b.uncertain || b.active == nil || !reflect.DeepEqual(b.active.snapshot, s) {
		return backendError("RECONCILE", ns.ErrRecovery, nil)
	}
	if _, err := b.readSnapshot(s); err != nil {
		return err
	}
	if err := b.opts.Installed.Verify(ctx); err != nil {
		return err
	}
	return b.verifyTarget(ctx, s)
}
func (b *Backend) Restore(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, e := b.readSnapshot(s)
	if e != nil {
		return e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return backendError("RESTORE", ns.ErrUnsupported, e)
	}
	b.uncertain = true
	if s.WasEnabled {
		raw, e := b.opts.Artifacts.Read(s.Artifacts[0])
		if e != nil {
			return e
		}
		if e = b.opts.Publisher.Publish(raw); e != nil {
			return e
		}
		if e = b.opts.Services.Ensure(ctx, ex.FRRService, ex.Start); e != nil {
			return e
		}
		if e = b.reload(ctx, s.Artifacts[0], ex.Restore); e != nil {
			return e
		}
	} else {
		if e = b.opts.Services.Ensure(ctx, ex.FRRService, ex.Stop); e != nil {
			return e
		}
		// Avoid leaving a failed first-enable artifact for a manual unit start.
		raw := []byte("frr defaults traditional\nhostname ngfw-m5\nservice integrated-vtysh-config\nend\n")
		if len(s.Artifacts) > 0 {
			raw, e = b.opts.Artifacts.Read(s.Artifacts[0])
			if e != nil {
				return e
			}
		}
		if e = b.opts.Publisher.Publish(raw); e != nil {
			return e
		}
	}
	if e = b.verifyTarget(ctx, s); e != nil {
		return e
	}
	b.prepared = map[string]*pending{}
	return b.accept(a)
}
