package frr

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type testClock struct{ ticks int64 }

func (c *testClock) Now() time.Time    { return time.Unix(100, 0).UTC().Add(time.Duration(c.ticks)) }
func (c *testClock) BoottimeNS() int64 { return c.ticks }

type testProfile struct {
	calls int
	err   error
}

func (p *testProfile) Verify(context.Context) error { p.calls++; return p.err }

type testSecrets struct{}

func (testSecrets) Resolve(_ context.Context, ref string, _ ex.SecretPurpose) (ex.SecretMaterial, error) {
	raw := []byte("test-secret")
	return ex.SecretMaterial{Reference: ref, Bytes: raw, SHA256: state.Digest(raw)}, nil
}

type testServices struct {
	state   ex.ServiceState
	actions []ex.ServiceAction
}

func (s *testServices) Inspect(context.Context, ex.ServiceID) (ex.ServiceState, error) {
	return s.state, nil
}
func (s *testServices) Ensure(_ context.Context, _ ex.ServiceID, a ex.ServiceAction) error {
	s.actions = append(s.actions, a)
	s.state.Active = a != ex.Stop
	s.state.PID = 0
	if s.state.Active {
		s.state.PID = 42
	}
	return nil
}

type testPublisher struct {
	data  []byte
	calls int
	err   error
}

func (p *testPublisher) Publish(raw []byte) error {
	p.calls++
	if p.err != nil {
		return p.err
	}
	p.data = bytes.Clone(raw)
	return nil
}

type testObserver struct {
	snapshot resources.KernelSnapshot
	calls    int
}

func (o *testObserver) Observe(context.Context) (resources.KernelSnapshot, error) {
	o.calls++
	return o.snapshot, nil
}

type testRunner struct {
	commands     []ex.Command
	delta        bool
	failApply    bool
	syntaxStderr bool
}

func (r *testRunner) Run(_ context.Context, c ex.Command) (ex.Result, error) {
	r.commands = append(r.commands, c)
	if len(c.Args) > 0 && c.Args[len(c.Args)-1] == "show running-config no-header" {
		return ex.Result{Stdout: []byte("hostname lab\nip forwarding\nipv6 forwarding\n")}, nil
	}
	if c.Phase == ex.Prepare {
		return ex.Result{HadStderr: r.syntaxStderr}, nil
	}
	if c.Tool == ex.FRRReload {
		if c.Args[0] == "--reload" && r.failApply {
			return ex.Result{}, errors.New("private-authentication-value")
		}
		if c.Args[0] == "--test" && r.delta {
			return ex.Result{Stdout: []byte("Lines To Add\nneighbor secret-value\n")}, nil
		}
	}
	if c.Phase == ex.Status {
		files := map[string]string{"show bgp ipv4 unicast summary json": "bgp.json", "show ip ospf neighbor json": "ospf.json", "show ip ospf interface json": "interfaces.json", "show bfd peers json": "bfd.json", "show ip route json": "routes.json", "show bgp ipv4 unicast neighbors 192.0.2.1 routes json": "accepted.json", "show bgp ipv4 unicast neighbors 192.0.2.1 advertised-routes json": "advertised.json"}
		name := files[c.Args[len(c.Args)-1]]
		if name == "" {
			return ex.Result{}, errors.New("unknown status command")
		}
		raw, e := os.ReadFile(filepath.Join("testdata", name))
		return ex.Result{Stdout: raw}, e
	}
	return ex.Result{}, nil
}

type testRig struct {
	b        *Backend
	o        Options
	r        *testRunner
	s        *testServices
	p        *testPublisher
	proof    *testProfile
	clock    *testClock
	observer *testObserver
}

func newRig(t *testing.T) *testRig {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := state.NewArtifactStore(filepath.Join(root, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	rig := &testRig{r: &testRunner{}, s: &testServices{state: ex.ServiceState{Loaded: true}}, p: &testPublisher{}, proof: &testProfile{}, clock: &testClock{}, observer: &testObserver{}}
	rig.o = Options{Runner: rig.r, Services: rig.s, Artifacts: a, Secrets: testSecrets{}, Observer: rig.observer, Clock: rig.clock, Publisher: rig.p, Installed: rig.proof, Profile: ProfileUbuntu844}
	rig.b, e = NewFRRBackend(rig.o)
	if e != nil {
		t.Fatal(e)
	}
	return rig
}
func enable(t *testing.T, r *testRig, g ns.Generation) ns.Prepared {
	t.Helper()
	if _, e := r.b.Snapshot(context.Background()); e != nil {
		t.Fatal(e)
	}
	p, e := r.b.Prepare(context.Background(), fixture(), g)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.b.Apply(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	if e = r.b.Verify(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestBackendConstructionAndInactiveStatusHaveNoIO(t *testing.T) {
	r := newRig(t)
	status, e := r.b.Status(context.Background(), domain.RoutingQuery{})
	if e != nil || status.Subsystem.Configured || len(r.r.commands)+len(r.s.actions)+r.proof.calls+r.p.calls != 0 {
		t.Fatalf("inactive side effects: %+v %v", status, e)
	}
	if _, e = os.Stat(r.o.Artifacts.Root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("constructor created state")
	}
}

func TestActiveVerificationOutlivesPreparedTTLAndStatusCannotWaitForReload(t *testing.T) {
	r := newRig(t)
	p := enable(t, r, 7)
	s, e := r.b.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	r.clock.ticks += int64(6 * time.Minute)
	if e = r.b.Verify(context.Background(), p); e == nil {
		t.Fatal("expired Prepare handle accepted")
	}
	if e = r.b.VerifyActive(context.Background(), s); e != nil {
		t.Fatal("accepted config expired with Prepare handle", e)
	}
	r.b.mu.Lock()
	started := time.Now()
	_, e = r.b.Status(context.Background(), domain.RoutingQuery{View: "summary"})
	r.b.mu.Unlock()
	var coded interface{ ErrorCode() string }
	if !errors.As(e, &coded) || coded.ErrorCode() != "M5_STATUS_BUSY" || time.Since(started) > 100*time.Millisecond {
		t.Fatal("status waited behind reload", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = r.b.Status(ctx, domain.RoutingQuery{View: "summary"}); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestBackendLifecycleAndProcessRestartRestoresDesiredConfig(t *testing.T) {
	r := newRig(t)
	p := enable(t, r, 7)
	before := bytes.Clone(r.p.data)
	if got, e := r.b.Apply(context.Background(), p); e != nil || got.Changed {
		t.Fatalf("not idempotent: %+v %v", got, e)
	}
	snapshot, e := r.b.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	other, e := NewFRRBackend(r.o)
	if e != nil {
		t.Fatal(e)
	}
	loaded, e := other.Snapshot(context.Background())
	if e != nil || loaded.Digest != snapshot.Digest {
		t.Fatal("lost accepted manifest", e)
	}
	r.s.state.Active = false
	r.s.state.PID = 0
	if e = other.Restore(context.Background(), snapshot); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(before, r.p.data) || !r.s.state.Active {
		t.Fatal("restore did not use previous exact desired config")
	}
	status, e := other.Status(context.Background(), domain.RoutingQuery{View: "summary"})
	if e != nil || len(status.BGPNeighbors) != 1 || len(status.BFD) == 0 {
		t.Fatalf("native fixture status: %+v %v", status, e)
	}
	for _, command := range r.r.commands {
		text := strings.Join(command.Args, " ")
		if strings.Contains(text, "--overwrite") || strings.Contains(text, "write memory") {
			t.Fatal("second config authority")
		}
		if command.Tool == ex.FRRReload && command.Args[0] == "--reload" && command.Args[len(command.Args)-1] != configDir+"/frr.conf" {
			t.Fatal("vendor reload implicitly writes memory for an alternate input filename")
		}
	}
}
func TestInheritedDomainDeltaDoesNotMaskRoutingDrift(t *testing.T) {
	const headers = "Lines To Delete\n===============\n"
	const inherited = headers + "no domainname localdomain"
	if !inheritedDomainDelta(inherited, "localdomain") {
		t.Fatal("vtysh UTS default should be accepted")
	}
	for _, delta := range []string{
		headers + "no domainname foreign.example",
		inherited + "\nno ip protocol bgp route-map ngfw_fib",
		"Lines To Add\n============\ndomainname localdomain",
	} {
		if inheritedDomainDelta(delta, "localdomain") {
			t.Fatalf("accepted material config drift: %s", delta)
		}
	}
}

func TestBackendVerifyRejectsSuccessfulNonemptyDeltaAndCompensates(t *testing.T) {
	r := newRig(t)
	old, e := r.b.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	p, e := r.b.Prepare(context.Background(), fixture(), 8)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.b.Verify(context.Background(), p); e == nil {
		t.Fatal("verify without apply accepted")
	}
	if _, e = r.b.Apply(context.Background(), p); e != nil {
		t.Fatal(e)
	}
	r.r.delta = true
	if e = r.b.Verify(context.Background(), p); e == nil || strings.Contains(e.Error(), "secret-value") {
		t.Fatal("delta accepted or disclosed", e)
	}
	if _, e = r.b.Snapshot(context.Background()); e == nil {
		t.Fatal("partial apply treated as accepted")
	}
	if e = r.b.Restore(context.Background(), old); e != nil {
		t.Fatal(e)
	}
	if r.s.state.Active || bytes.Contains(r.p.data, []byte("router bgp")) {
		t.Fatal("first-enable rollback left target running")
	}
}
func TestBackendPrepareHandleFencesAndForeignService(t *testing.T) {
	for _, mode := range []string{"forged", "expired", "artifact", "syntax", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			ctx := context.Background()
			if mode == "foreign" {
				r.s.state.Active = true
				r.s.state.PID = 44
				if _, e := r.b.Snapshot(ctx); e == nil {
					t.Fatal("adopted foreign daemon")
				}
				return
			}
			if _, e := r.b.Snapshot(ctx); e != nil {
				t.Fatal(e)
			}
			r.r.syntaxStderr = mode == "syntax"
			p, e := r.b.Prepare(ctx, fixture(), 9)
			if mode == "syntax" {
				if e == nil {
					t.Fatal("syntax diagnostic accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "forged":
				p.Generation++
			case "expired":
				r.clock.ticks = int64(6 * time.Minute)
			case "artifact":
				path, _ := r.o.Artifacts.Path(p.Artifacts[0])
				if e = os.WriteFile(path, []byte("tampered"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = r.b.Apply(ctx, p); e == nil || r.p.calls != 0 || len(r.s.actions) != 0 {
				t.Fatal("unsafe prepared handle mutated runtime", e)
			}
		})
	}
}
func TestBackendApplyFailureIsSanitizedAndRestorable(t *testing.T) {
	r := newRig(t)
	old, e := r.b.Snapshot(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	p, e := r.b.Prepare(context.Background(), fixture(), 10)
	if e != nil {
		t.Fatal(e)
	}
	r.r.failApply = true
	if _, e = r.b.Apply(context.Background(), p); e == nil || strings.Contains(e.Error(), "authentication") {
		t.Fatal("apply failed unsafely", e)
	}
	if e = r.b.Restore(context.Background(), old); e != nil {
		t.Fatal(e)
	}
}
func TestBackendReserveGuardsExactPrefixAndKeepsAcceptedSnapshot(t *testing.T) {
	r := newRig(t)
	enable(t, r, 11)
	old := r.b.active.snapshot
	claim := resources.RouteClaim{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24"}, Owner: resources.SentinelManaged, Protocol: 200}
	if e := r.b.Reserve(context.Background(), []resources.RouteClaim{claim}); e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(r.p.data, []byte("permit 203.0.113.0/24\n")) || bytes.Contains(r.p.data, []byte("ngfw_reserved seq 10 permit 0.0.0.0/0 le 32")) || r.b.active.snapshot.Digest != old.Digest {
		t.Fatal("reservation changed authority or widened prefix")
	}
	if e := r.b.Restore(context.Background(), old); e != nil {
		t.Fatal(e)
	}
}
func TestNativePeerRouteViewsAreBoundedAndNotFIBClaims(t *testing.T) {
	for _, view := range []string{"bgp-accepted", "bgp-advertised", "bgp-received"} {
		name := "accepted.json"
		if view == "bgp-advertised" {
			name = "advertised.json"
		}
		if view == "bgp-received" {
			name = "received.json"
		}
		raw, e := os.ReadFile(filepath.Join("testdata", name))
		if e != nil {
			t.Fatal(e)
		}
		rows, e := DecodePeerRoutes(raw, view, "router", 1, time.Now())
		if e != nil || len(rows) == 0 {
			t.Fatal(view, e)
		}
		for _, row := range rows {
			if row.Installed || row.Selected {
				t.Fatal("peer RIB falsely shown as kernel FIB")
			}
			if view == "bgp-received" && row.Prefix == "10.10.0.0/24" && (row.MetricReported || row.Reason != "MED_NOT_REPORTED") {
				t.Fatal("absent MED mislabeled as reported zero")
			}
		}
	}
	r := newRig(t)
	enable(t, r, 12)
	count := len(r.r.commands)
	for _, q := range []domain.RoutingQuery{{View: "show running-config"}, {View: "bgp-accepted", PeerID: "router;write"}, {View: "routes", Prefix: "0.0.0.0/0\nwrite"}} {
		if _, e := r.b.Status(context.Background(), q); e == nil {
			t.Fatal("unbounded query accepted")
		}
	}
	if len(r.r.commands) != count {
		t.Fatal("invalid query reached daemon")
	}
}

func TestBackendAcceptedHandlesDoNotAccumulateOrAllowSameGenerationReplacement(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	for generation := ns.Generation(1); generation <= 12; generation++ {
		enable(t, r, generation)
		if len(r.b.prepared) > 1 {
			t.Fatal("accepted prepared handles accumulated")
		}
	}
	changed := fixture()
	changed.MaxSessions++
	if _, e := r.b.Prepare(ctx, changed, 12); e == nil {
		t.Fatal("same generation accepted a different intent")
	}
}
