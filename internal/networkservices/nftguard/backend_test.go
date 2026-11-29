package nftguard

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
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func guardFixture() domain.Config {
	c := config.Defaults()
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "lan"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{
		{ID: "wan", SystemName: "eth0", ZoneID: "wan", AdminState: true, Mode: domain.InterfaceL3, IPv4Addresses: []string{"192.0.2.2/24"}},
		{ID: "lan", SystemName: "lan0", ZoneID: "lan", AdminState: true, Mode: domain.InterfaceL3, IPv4Addresses: []string{"10.10.0.1/24"}},
		{ID: "mgmt", SystemName: "mgmt0", ZoneID: "mgmt", AdminState: true, Mode: domain.InterfaceManagement, IPv4Addresses: []string{"192.168.100.1/24"}},
	}
	active := false
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"},
		OSPF:   &domain.OSPFConfig{Enabled: true, Interfaces: []domain.OSPFInterface{{InterfaceID: "wan", Area: "0.0.0.0", Passive: &active, BFDProfileID: "fast"}, {InterfaceID: "lan", Area: "0.0.0.0"}}},
		BGP:    &domain.BGPConfig{Enabled: true, LocalASN: 65000, Neighbors: []domain.BGPNeighbor{{ID: "router", Address: "192.0.2.1", RemoteASN: 65001, InterfaceID: "wan", UpdateSource: "192.0.2.2", BFDProfileID: "fast", AF: domain.BGPAddressFamily{Family: "IPV4_UNICAST", ImportRouteMap: "in", ExportRouteMap: "out"}}}},
		BFD:    domain.BFDConfig{Enabled: true, Profiles: []domain.BFDProfile{{ID: "fast"}}, Peers: []domain.BFDPeer{{ID: "router", Address: "192.0.2.1", LocalAddress: "192.0.2.2", InterfaceID: "wan", ProfileID: "fast"}}},
		Policy: domain.RoutePolicy{PrefixLists: []domain.PrefixList{{ID: "p", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "203.0.113.0/24"}}}}, RouteMaps: []domain.RouteMap{{ID: "in", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "p"}}}, {ID: "out", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "p"}}}}},
	}, LoadBalancer: &domain.HAProxyConfig{Enabled: true, Services: []domain.HAProxyService{{ID: "web", ListenAddress: "192.0.2.2", Port: 18088, Mode: "TCP", BackendID: "origin", Access: domain.ServiceAccess{SourceZones: []string{"wan"}, SourceCIDRs: []string{"192.0.2.0/24"}, InspectionMode: "DELIVERY_ONLY"}}}, Backends: []domain.HAProxyBackend{{ID: "origin", Mode: "TCP", Servers: []domain.HAProxyServer{{ID: "one", Address: "10.10.0.10", Port: 19080}}, Health: domain.LBHealthCheck{Kind: "TCP", Port: 19081}}}},
		HA: &domain.VRRPConfig{Enabled: true, Groups: []domain.VRRPGroup{{ID: "gateway", InterfaceID: "wan", VRID: 11, LocalAddress: "192.0.2.2", Addresses: []string{"192.0.2.254/24"}, Peers: []string{"192.0.2.1"}}}}}
	return c
}
func mustCompile(t *testing.T, c domain.Config, open bool) []byte {
	t.Helper()
	raw, e := CompileNetworkServiceGuard(domain.Config{}, c, 7, open, 60001)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func ruleExpressions(t *testing.T, raw []byte, label string) []any {
	t.Helper()
	d, e := decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, o := range d.NFT {
		if r, ok := o["rule"].(map[string]any); ok && r["comment"] == "m5:"+label {
			return r["expr"].([]any)
		}
	}
	t.Fatalf("missing rule %s", label)
	return nil
}
func TestCompilerScopesAndAuthorizationRemainSeparate(t *testing.T) {
	c := guardFixture()
	before, _ := json.Marshal(c)
	raw := mustCompile(t, c, true)
	after, _ := json.Marshal(c)
	if !bytes.Equal(before, after) {
		t.Fatal("pure compiler changed configuration")
	}
	for _, label := range []string{"bgp:scope", "bgp_reply:scope", "ospf:scope", "bfd:scope", "vrrp:scope", "listener:scope", "proxy:uid"} {
		_ = ruleExpressions(t, raw, label)
	}
	for label, required := range map[string][]string{
		"bgp:router:allow":   {"iifname", "eth0", "192.0.2.1", "192.0.2.2"},
		"bgp:router:reply":   {"state", "direction", "proto-dst", "179", "original"},
		"ospf:wan:allow":     {"iifname", "eth0", "prefix", "ttl", "1"},
		"bfd:router:allow":   {"iifname", "eth0", "192.0.2.1", "ttl", "255"},
		"vrrp:gateway:allow": {"iifname", "eth0", "192.0.2.1", "ttl", "255"},
		"listener:web:allow": {"eth0", "saddr", "prefix", "18088"},
		"proxy:client_reply": {"state", "direction", "original", "proto-dst", "18088"},
	} {
		expr, _ := json.Marshal(ruleExpressions(t, raw, label))
		for _, s := range required {
			if !bytes.Contains(expr, []byte(s)) {
				t.Fatal(label, s, string(expr))
			}
		}
	}
	if bytes.Contains(raw, []byte("ospf:lan:allow")) || bytes.Contains(raw, []byte(`"accept":`)) {
		t.Fatal("passive OSPF or unconditional accept leaked")
	}
	for i := 0; i < 10; i++ {
		if !bytes.Equal(raw, mustCompile(t, c, true)) {
			t.Fatal("non-deterministic artifact")
		}
	}
	closed := mustCompile(t, c, false)
	if bytes.Contains(closed, []byte(":allow")) {
		t.Fatal("closed input contains an allow")
	}
	c.NetworkServices = nil
	raw = mustCompile(t, c, true)
	if string(raw) != `{"nftables":[]}` {
		t.Fatal("disabled guard is not empty", string(raw))
	}
	if _, e := CompileNetworkServiceGuard(c, guardFixture(), 7, true, 0); e == nil {
		t.Fatal("root HAProxy uid accepted")
	}
	c = guardFixture()
	c.Interfaces[0].SystemName = "eth0\nflush ruleset"
	if _, e := CompileNetworkServiceGuard(domain.Config{}, c, 7, true, 60001); e == nil {
		t.Fatal("unsafe interface accepted")
	}
}

type fakeNFT struct {
	doc       []byte
	calls     []ex.Command
	mutations int
	fail      *ex.Result
	err       error
}

func (f *fakeNFT) Run(_ context.Context, c ex.Command) (ex.Result, error) {
	f.calls = append(f.calls, c)
	if f.fail != nil {
		return *f.fail, f.err
	}
	if c.Tool != ex.NFT {
		return ex.Result{}, errors.New("unexpected tool")
	}
	if slices.Contains(c.Args, "tables") {
		raw := `{"nftables":[{"table":{"family":"inet","name":"ngfw"}}]}`
		if len(f.doc) > 0 {
			raw = `{"nftables":[{"table":{"family":"inet","name":"ngfw"}},{"table":{"family":"inet","name":"` + Table + `"}}]}`
		}
		return ex.Result{Stdout: []byte(raw)}, nil
	}
	if slices.Contains(c.Args, "list") {
		return ex.Result{Stdout: bytes.Clone(f.doc)}, nil
	}
	if slices.Contains(c.Args, "-c") {
		return ex.Result{}, nil
	}
	f.mutations++
	d, e := decode(c.Stdin)
	if e != nil {
		return ex.Result{}, e
	}
	next := document{NFT: []object{}}
	for _, o := range d.NFT {
		if _, ok := o["delete"]; ok {
			continue
		}
		for _, v := range o {
			next.NFT = append(next.NFT, v.(map[string]any))
		}
	}
	if len(next.NFT) == 0 {
		f.doc = nil
	} else {
		f.doc, _ = json.Marshal(next)
	}
	return ex.Result{}, nil
}

type guardRig struct {
	backend              *Backend
	runner               *fakeNFT
	old, target, running domain.Config
	generation           uint64
	root                 string
	record               state.ActivationRecord
}

func newGuardRig(t *testing.T) *guardRig {
	t.Helper()
	r := &guardRig{runner: &fakeNFT{}, target: guardFixture(), generation: 6, root: t.TempDir()}
	if e := os.Chmod(r.root, 0700); e != nil {
		t.Fatal(e)
	}
	r.old = r.target
	r.old.NetworkServices = nil
	r.running = r.old
	a, e := state.NewArtifactStore(filepath.Join(r.root, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	r.backend, e = NewBackend(Options{Runner: r.runner, Artifacts: a, Journal: &state.Journal{Path: filepath.Join(r.root, "activation.json")}, ServiceUID: 60001, Running: func() (domain.Config, uint64) { return r.running, r.generation }})
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func (r *guardRig) journal(t *testing.T, old, target domain.Config, oldGen uint64, before ns.Snapshot, closed, open ns.Prepared) {
	t.Helper()
	previous, _, _, e := dataplane.PrepareNetworkServicesActivation(old, oldGen, dataplane.M2CompileOptions{Epoch: 5})
	if e != nil {
		t.Fatal(e)
	}
	next, _, _, e := dataplane.PrepareNetworkServicesActivation(target, uint64(open.Generation), dataplane.M2CompileOptions{Epoch: 6})
	if e != nil {
		t.Fatal(e)
	}
	r.record = state.ActivationRecord{Schema: 1, Phase: "PREPARED", PreviousGeneration: oldGen, TargetGeneration: uint64(open.Generation), PreviousConfig: old, TargetConfig: target, PreviousDataplane: previous, TargetDataplane: next, GuardPrevious: before, GuardClosed: closed, GuardTarget: open, WrittenAt: time.Now().UTC()}
	if e = r.backend.options.Journal.Save(r.record); e != nil {
		t.Fatal(e)
	}
}
func (r *guardRig) prepare(t *testing.T) (ns.Snapshot, ns.Prepared, ns.Prepared) {
	t.Helper()
	ctx := context.Background()
	before, e := r.backend.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	closed, e := r.backend.Prepare(ctx, r.old, r.target, 7, false)
	if e != nil {
		t.Fatal(e)
	}
	open, e := r.backend.Prepare(ctx, r.old, r.target, 7, true)
	if e != nil {
		t.Fatal(e)
	}
	return before, closed, open
}
func TestBackendRequiresWALAndPublishedRunningBeforeOpening(t *testing.T) {
	r := newGuardRig(t)
	ctx := context.Background()
	if len(r.runner.calls) != 0 {
		t.Fatal("constructor performed IO")
	}
	before, closed, open := r.prepare(t)
	if r.runner.mutations != 0 {
		t.Fatal("preflight mutated kernel")
	}
	if e := r.backend.Apply(ctx, closed); e == nil {
		t.Fatal("un-journaled mutation accepted")
	}
	if e := r.backend.VerifyClosed(ctx, closed); e == nil {
		t.Fatal("missing WAL authorized daemon mutation")
	}
	r.journal(t, r.old, r.target, 6, before, closed, open)
	if e := r.backend.Apply(ctx, open); e == nil {
		t.Fatal("opened before Running publication")
	}
	if e := r.backend.Apply(ctx, closed); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.Verify(ctx, closed); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.VerifyClosed(ctx, closed); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.Restore(ctx, before); e != nil {
		t.Fatal(e)
	}
	if r.runner.doc != nil {
		t.Fatal("compensation left a table")
	}
	if e := r.backend.Apply(ctx, closed); e != nil {
		t.Fatal(e)
	}
	r.running, r.generation = r.target, 7
	if e := r.backend.Apply(ctx, open); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.Verify(ctx, open); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.VerifyClosed(ctx, open); e == nil {
		t.Fatal("open target used as daemon mutation fence")
	}
	if e := r.backend.VerifyClosed(ctx, closed); e == nil {
		t.Fatal("stale closed handle authorized daemon mutation")
	}
	foreign := open
	foreign.Generation = 8
	foreign.Digest = preparedDigest(foreign)
	if e := r.backend.Apply(ctx, foreign); e == nil {
		t.Fatal("forged generation accepted")
	}
	r.record.Phase = "FINALIZED"
	accepted := &state.Journal{Path: filepath.Join(r.root, "accepted.json")}
	if e := accepted.Save(r.record); e != nil {
		t.Fatal(e)
	}
	if e := r.backend.options.Journal.Clear(); e != nil {
		t.Fatal(e)
	}
	restarted, e := NewBackend(r.backend.options)
	if e != nil {
		t.Fatal(e)
	}
	s, e := restarted.Snapshot(ctx)
	if e != nil || !s.WasEnabled || s.Digest != open.Digest {
		t.Fatal("restart lost exact guard provenance", s, e)
	}
	if e := restarted.Apply(ctx, closed); e == nil {
		t.Fatal("accepted manifest authorized a fresh mutation without WAL")
	}
	if bytes.Contains(r.runner.doc, []byte(`"name":"ngfw"`)) {
		t.Fatal("touched the M1 table")
	}
}
func TestGuardDoesNotAdoptOwnerCommentOrIgnoreExtraRules(t *testing.T) {
	r := newGuardRig(t)
	r.runner.doc = mustCompile(t, r.target, true)
	ctx := context.Background()
	if _, e := r.backend.Snapshot(ctx); e == nil {
		t.Fatal("owner comment alone adopted foreign table")
	}
	if _, e := r.backend.Prepare(ctx, r.old, r.target, 7, false); e == nil || r.runner.mutations != 0 {
		t.Fatal("foreign table changed", e)
	}
	r = newGuardRig(t)
	before, closed, open := r.prepare(t)
	r.journal(t, r.old, r.target, 6, before, closed, open)
	if e := r.backend.Apply(ctx, closed); e != nil {
		t.Fatal(e)
	}
	d, _ := decode(r.runner.doc)
	d.NFT = append(d.NFT, object{"rule": object{"family": "inet", "table": Table, "chain": "input", "expr": []object{{"accept": nil}}}})
	r.runner.doc, _ = json.Marshal(d)
	if _, e := r.backend.Snapshot(ctx); e == nil {
		t.Fatal("extra rule ignored")
	}
	n := r.runner.mutations
	if e := r.backend.Restore(ctx, before); e == nil || r.runner.mutations != n {
		t.Fatal("overwrote a foreign mutation", e)
	}
}
func TestGuardObservationFailuresFailClosed(t *testing.T) {
	for _, result := range []ex.Result{{Stdout: []byte(`null`)}, {Stdout: []byte(`{"nftables":null}`)}, {Stdout: []byte(`{"nftables":[]}`), HadStderr: true}, {ExitCode: 1}, {Truncated: true}, {Stdout: []byte(`{"nftables":[]} {}`)}} {
		r := newGuardRig(t)
		r.runner.fail = &result
		if _, e := r.backend.Snapshot(context.Background()); e == nil || r.runner.mutations != 0 {
			t.Fatal("bad observation admitted", result, e)
		}
	}
}
func TestNormalizedCountersDoNotHideSemanticDrift(t *testing.T) {
	raw := mustCompile(t, guardFixture(), true)
	want, e := normalize(raw)
	if e != nil {
		t.Fatal(e)
	}
	d, _ := decode(raw)
	for _, o := range d.NFT {
		for _, v := range o {
			m := v.(map[string]any)
			m["handle"] = json.Number("20")
			if expr, ok := m["expr"].([]any); ok {
				for _, x := range expr {
					if m, ok := x.(map[string]any); ok {
						if _, ok = m["counter"]; ok {
							m["counter"] = object{"packets": 123, "bytes": 456}
						}
					}
				}
			}
		}
	}
	changed, _ := json.Marshal(d)
	got, e := normalize(changed)
	if e != nil || !bytes.Equal(got, want) {
		t.Fatal("mutable counters affected static verification", e)
	}
	changed = bytes.Replace(changed, []byte(`"policy":"accept"`), []byte(`"policy":"drop"`), 1)
	got, e = normalize(changed)
	if e == nil && bytes.Equal(got, want) {
		t.Fatal("policy drift ignored")
	}
	if !strings.Contains(string(want), "ngfw_m5_services") || reflect.DeepEqual(want, []byte{}) {
		t.Fatal("empty normalized proof")
	}
}
