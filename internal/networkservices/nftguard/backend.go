// Package nftguard owns only inet ngfw_m5_services. It never flushes a ruleset
// or writes M1/M2/M3/M4 tables. Every mutation is authorized by the outer WAL.
package nftguard

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type Options struct {
	Runner     ex.Runner
	Artifacts  *state.ArtifactStore
	Journal    *state.Journal
	ServiceUID uint32 // installed dedicated HAProxy uid, never a Candidate value
	Running    func() (domain.Config, uint64)
}
type Backend struct {
	mu      sync.Mutex
	options Options
}
type intent struct {
	Schema     uint16        `json:"schema"`
	Previous   domain.Config `json:"previous"`
	Target     domain.Config `json:"target"`
	Generation ns.Generation `json:"generation"`
	Open       bool          `json:"open"`
	ServiceUID uint32        `json:"service_uid"`
}
type observation struct {
	raw, canonical []byte
	present        bool
}
type proofs struct {
	snapshots []ns.Snapshot
	wal       state.ActivationRecord
	hasWAL    bool
}

var _ ns.GuardBackend = (*Backend)(nil)

func NewBackend(o Options) (*Backend, error) {
	if o.Runner == nil || o.Artifacts == nil || o.Journal == nil || !filepath.IsAbs(o.Journal.Path) || o.Running == nil {
		return nil, guardError("CONSTRUCT", ns.ErrValidation, nil)
	}
	return &Backend{options: o}, nil // no filesystem, kernel, daemon or timer IO
}
func guardError(phase, code string, cause error) error {
	return &ns.AdapterError{Subsystem: "guard", Phase: phase, Code: code, Cause: cause}
}
func absent() ns.Snapshot {
	return ns.Snapshot{Subsystem: "guard", Digest: state.Digest([]byte("m5-guard-absent-schema-1"))}
}
func preparedDigest(p ns.Prepared) string {
	p.Digest = ""
	raw, _ := json.Marshal(p)
	return state.Digest(raw)
}
func asSnapshot(p ns.Prepared, enabled bool) ns.Snapshot {
	return ns.Snapshot{Subsystem: p.Subsystem, Digest: p.Digest, Generation: p.Generation, Artifacts: slices.Clone(p.Artifacts), WasEnabled: enabled}
}

func lbEnabled(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.LoadBalancer != nil && c.NetworkServices.LoadBalancer.Enabled
}

func (b *Backend) load(p ns.Prepared) (intent, []byte, error) {
	var v intent
	if p.Subsystem != "guard" || p.Generation == 0 || len(p.Artifacts) != 1 || p.Digest != preparedDigest(p) {
		return v, nil, guardError("ARTIFACT", ns.ErrConflict, nil)
	}
	raw, e := b.options.Artifacts.Read(p.Artifacts[0])
	if e != nil {
		return v, nil, guardError("ARTIFACT", ns.ErrRecovery, e)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&v); e != nil || v.Schema != 1 || v.Generation != p.Generation ||
		((lbEnabled(v.Previous) || lbEnabled(v.Target)) && v.ServiceUID != b.options.ServiceUID) {
		return v, nil, guardError("ARTIFACT", ns.ErrRecovery, e)
	}
	doc, e := CompileNetworkServiceGuard(v.Previous, v.Target, v.Generation, v.Open, v.ServiceUID)
	return v, doc, e
}
func (b *Backend) proofSet() (proofs, error) {
	var p proofs
	accepted := &state.Journal{Path: filepath.Join(filepath.Dir(b.options.Journal.Path), "accepted.json")}
	for _, j := range []*state.Journal{accepted, b.options.Journal} {
		r, ok, e := j.Load()
		if e != nil {
			return p, guardError("PROVENANCE", ns.ErrRecovery, e)
		}
		if !ok {
			continue
		}
		for _, v := range []struct {
			handle ns.Prepared
			open   bool
		}{{r.GuardClosed, false}, {r.GuardTarget, true}} {
			value, _, e := b.load(v.handle)
			if e != nil {
				return p, e
			}
			if value.Open != v.open || uint64(value.Generation) != r.TargetGeneration || ns.ConfigDigest(value.Previous) != ns.ConfigDigest(r.PreviousConfig) || ns.ConfigDigest(value.Target) != ns.ConfigDigest(r.TargetConfig) {
				return p, guardError("PROVENANCE", ns.ErrRecovery, nil)
			}
		}
		if j == accepted {
			if r.Phase != "FINALIZED" {
				return p, guardError("PROVENANCE", ns.ErrRecovery, nil)
			}
			p.snapshots = append(p.snapshots, asSnapshot(r.GuardTarget, true))
		} else {
			p.hasWAL = true
			p.wal = r
			p.snapshots = append(p.snapshots, r.GuardPrevious, asSnapshot(r.GuardClosed, true), asSnapshot(r.GuardTarget, true))
		}
	}
	return p, nil
}
func (b *Backend) run(ctx context.Context, phase ex.CommandPhase, args []string, input []byte) ([]byte, error) {
	r, e := b.options.Runner.Run(ctx, ex.Command{Tool: ex.NFT, Phase: phase, Args: args, Stdin: input})
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr || len(bytes.TrimSpace(r.Stderr)) != 0 {
		return nil, guardError(string(phase), "M5_NFT_FAILED", e)
	}
	return r.Stdout, nil
}
func (b *Backend) observe(ctx context.Context, phase ex.CommandPhase) (observation, error) {
	var out observation
	raw, e := b.run(ctx, phase, []string{"-j", "list", "tables"}, nil)
	if e != nil {
		return out, e
	}
	d, e := decode(raw)
	if e != nil {
		return out, guardError(string(phase), "M5_OBSERVATION_INVALID", e)
	}
	for _, o := range d.NFT {
		if _, ok := o["metainfo"]; ok {
			continue
		}
		v, ok := o["table"].(map[string]any)
		if len(o) != 1 || !ok || stringValue(v["family"]) == "" || stringValue(v["name"]) == "" {
			return out, guardError(string(phase), "M5_OBSERVATION_INVALID", nil)
		}
		if v["family"] == "inet" && v["name"] == Table {
			if out.present {
				return out, guardError(string(phase), "M5_OBSERVATION_INVALID", nil)
			}
			out.present = true
		}
	}
	if !out.present {
		out.raw = []byte(`{"nftables":[]}`)
		out.canonical = out.raw
		return out, nil
	}
	out.raw, e = b.run(ctx, phase, []string{"-j", "-nn", "list", "table", "inet", Table}, nil)
	if e != nil {
		return out, e
	}
	out.canonical, e = normalize(out.raw)
	if e != nil {
		return out, guardError(string(phase), "M5_OBSERVATION_INVALID", e)
	}
	return out, nil
}
func (b *Backend) known(o observation, p proofs) (ns.Snapshot, error) {
	if !o.present {
		return absent(), nil
	}
	for _, s := range p.snapshots {
		if reflect.DeepEqual(s, absent()) {
			continue
		}
		_, raw, e := b.load(ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: s.Artifacts})
		if e != nil {
			return ns.Snapshot{}, e
		}
		canonical, e := normalize(raw)
		if e != nil {
			return ns.Snapshot{}, e
		}
		if bytes.Equal(o.canonical, canonical) {
			return asSnapshot(ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: s.Artifacts}, true), nil
		}
	}
	return ns.Snapshot{}, guardError("PROVENANCE", ns.ErrConflict, nil)
}
func (b *Backend) Snapshot(ctx context.Context) (ns.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, e := b.proofSet()
	if e != nil {
		return ns.Snapshot{}, e
	}
	o, e := b.observe(ctx, ex.Snapshot)
	if e != nil {
		return ns.Snapshot{}, e
	}
	if !o.present && !p.hasWAL && len(p.snapshots) > 0 {
		for _, s := range p.snapshots {
			_, raw, e := b.load(ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: s.Artifacts})
			if e != nil {
				return ns.Snapshot{}, e
			}
			d, _ := decode(raw)
			if len(d.NFT) > 0 {
				return ns.Snapshot{}, guardError("SNAPSHOT", ns.ErrRecovery, nil)
			}
		}
	}
	return b.known(o, p)
}
func batch(raw []byte, present bool) ([]byte, error) {
	d, e := decode(raw)
	if e != nil {
		return nil, e
	}
	out := document{NFT: []object{}}
	if present {
		out.NFT = append(out.NFT, object{"delete": object{"table": object{"family": "inet", "name": Table}}})
	}
	for _, o := range d.NFT {
		verb := "add"
		if _, ok := o["table"]; ok {
			verb = "create"
		}
		out.NFT = append(out.NFT, object{verb: o})
	}
	return json.Marshal(out)
}
func (b *Backend) Prepare(ctx context.Context, previous, target domain.Config, g ns.Generation, open bool) (ns.Prepared, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	uid := b.options.ServiceUID
	if !lbEnabled(previous) && !lbEnabled(target) {
		uid = 0
	}
	doc, e := CompileNetworkServiceGuard(previous, target, g, open, uid)
	if e != nil {
		return ns.Prepared{}, e
	}
	// Explicit M5 preflight only. Steady disabled callers never construct/apply
	// this backend through the legacy coordinator path.
	p, e := b.proofSet()
	if e != nil {
		return ns.Prepared{}, e
	}
	o, e := b.observe(ctx, ex.Prepare)
	if e != nil {
		return ns.Prepared{}, e
	}
	if _, e = b.known(o, p); e != nil {
		return ns.Prepared{}, e
	}
	input, e := batch(doc, o.present)
	if e != nil {
		return ns.Prepared{}, e
	}
	if len(input) > len(`{"nftables":[]}`) {
		if _, e = b.run(ctx, ex.Prepare, []string{"-j", "-c", "-f", "-"}, input); e != nil {
			return ns.Prepared{}, e
		}
	}
	v := intent{Schema: 1, Previous: previous, Target: target, Generation: g, Open: open, ServiceUID: uid}
	raw, e := json.Marshal(v)
	if e != nil {
		return ns.Prepared{}, e
	}
	ref, e := b.options.Artifacts.Put("guard_intent", raw)
	if e != nil {
		return ns.Prepared{}, e
	}
	h := ns.Prepared{Subsystem: "guard", Generation: g, Artifacts: []ns.ArtifactRef{ref}}
	h.Digest = preparedDigest(h)
	return h, nil
}
func (b *Backend) openAllowed(v intent) bool {
	if !v.Open {
		return true
	}
	c, g := b.options.Running()
	return g == uint64(v.Generation) && ns.ConfigDigest(c) == ns.ConfigDigest(v.Target)
}
func (b *Backend) replace(ctx context.Context, raw []byte, p proofs, phase ex.CommandPhase) error {
	o, e := b.observe(ctx, phase)
	if e != nil {
		return e
	}
	if _, e = b.known(o, p); e != nil {
		return e
	}
	expected, e := normalize(raw)
	if e != nil {
		return e
	}
	if bytes.Equal(expected, o.canonical) {
		return nil
	}
	input, e := batch(raw, o.present)
	if e != nil {
		return e
	}
	if _, e = b.run(ctx, phase, []string{"-j", "-c", "-f", "-"}, input); e != nil {
		return e
	}
	if _, e = b.run(ctx, phase, []string{"-j", "-f", "-"}, input); e != nil {
		return e
	}
	got, e := b.observe(ctx, ex.Verify)
	if e != nil {
		return e
	}
	if !bytes.Equal(got.canonical, expected) {
		return guardError(string(phase), "M5_VERIFY_FAILED", nil)
	}
	return nil
}
func (b *Backend) Apply(ctx context.Context, h ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, raw, e := b.load(h)
	if e != nil {
		return e
	}
	p, e := b.proofSet()
	if e != nil {
		return e
	}
	if !p.hasWAL || (!reflect.DeepEqual(h, p.wal.GuardClosed) && !reflect.DeepEqual(h, p.wal.GuardTarget)) || !b.openAllowed(v) {
		return guardError("APPLY", ns.ErrConflict, nil)
	}
	return b.replace(ctx, raw, p, ex.Apply)
}
func (b *Backend) Verify(ctx context.Context, h ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, raw, e := b.load(h)
	if e != nil {
		return e
	}
	expected, e := normalize(raw)
	if e != nil {
		return e
	}
	o, e := b.observe(ctx, ex.Verify)
	if e != nil {
		return e
	}
	if !bytes.Equal(o.canonical, expected) {
		return guardError("VERIFY", "M5_VERIFY_FAILED", nil)
	}
	return nil
}

// VerifyClosed is the daemon adapter's mutation precondition. Verify alone can
// also verify an open target; it must not authorize a daemon reload as a fence.
func (b *Backend) VerifyClosed(ctx context.Context, h ns.Prepared) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, raw, e := b.load(h)
	if e != nil {
		return e
	}
	if v.Open {
		return guardError("VERIFY_CLOSED", ns.ErrConflict, nil)
	}
	p, e := b.proofSet()
	if e != nil {
		return e
	}
	if !p.hasWAL || !reflect.DeepEqual(h, p.wal.GuardClosed) {
		return guardError("VERIFY_CLOSED", ns.ErrConflict, nil)
	}
	expected, e := normalize(raw)
	if e != nil {
		return e
	}
	o, e := b.observe(ctx, ex.Verify)
	if e != nil {
		return e
	}
	if !bytes.Equal(o.canonical, expected) {
		return guardError("VERIFY_CLOSED", "M5_VERIFY_FAILED", nil)
	}
	return nil
}
func (b *Backend) Restore(ctx context.Context, s ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, e := b.proofSet()
	if e != nil {
		return e
	}
	if !p.hasWAL || !reflect.DeepEqual(s, p.wal.GuardPrevious) {
		return guardError("RESTORE", ns.ErrConflict, nil)
	}
	raw := []byte(`{"nftables":[]}`)
	if !reflect.DeepEqual(s, absent()) {
		v, doc, e := b.load(ns.Prepared{Subsystem: s.Subsystem, Digest: s.Digest, Generation: s.Generation, Artifacts: s.Artifacts})
		if e != nil {
			return e
		}
		if !b.openAllowed(v) {
			return guardError("RESTORE", ns.ErrConflict, nil)
		}
		raw = doc
	}
	return b.replace(ctx, raw, p, ex.Restore)
}
