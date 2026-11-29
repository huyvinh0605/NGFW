package haproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type testClock struct {
	boot int64
	now  time.Time
}

func (c *testClock) Now() time.Time    { return c.now }
func (c *testClock) BoottimeNS() int64 { return c.boot }

type testProfile struct {
	calls int
	bad   bool
}

func (p *testProfile) Verify(context.Context) error {
	p.calls++
	if p.bad {
		return errors.New("profile unavailable")
	}
	return nil
}

type testGuard struct {
	bad   bool
	calls int
}

func (g *testGuard) VerifyClosed(context.Context, ns.Prepared) error {
	g.calls++
	if g.bad {
		return errors.New("admission not closed")
	}
	return nil
}

type testSecrets map[string][]byte

func (s testSecrets) Resolve(_ context.Context, ref string, p ex.SecretPurpose) (ex.SecretMaterial, error) {
	v := s[secretKey(ref, p)]
	if v == nil {
		return ex.SecretMaterial{}, errors.New("missing")
	}
	return ex.SecretMaterial{Reference: ref, Bytes: v, SHA256: state.Digest(v)}, nil
}

type testPublication struct {
	current        []byte
	writes, stages int
	bad            bool
}

func (p *testPublication) SecretPath(s SecretBlob) (string, error) {
	return "/private/" + s.SHA256 + ".pem", nil
}
func (p *testPublication) Stage([]SecretBlob) error { p.stages++; return nil }
func (p *testPublication) Publish(raw []byte) error {
	p.writes++
	p.current = bytes.Clone(raw)
	if p.bad {
		return errors.New("publish failed")
	}
	return nil
}
func (p *testPublication) Verify(raw []byte) error {
	if !bytes.Equal(p.current, raw) {
		return errors.New("drift")
	}
	return nil
}

type testRunner struct {
	calls int
	bad   bool
}

func (r *testRunner) Run(_ context.Context, c ex.Command) (ex.Result, error) {
	r.calls++
	if c.Tool != ex.HAProxy || !c.SecretOutput || strings.Join(c.Args[:3], " ") != "-c -q -f" {
		panic("invalid syntax command")
	}
	if r.bad {
		return ex.Result{ExitCode: 1, HadStderr: true, Stderr: []byte("PRIVATE_KEY_SENTINEL")}, errors.New("PRIVATE_KEY_SENTINEL")
	}
	return ex.Result{}, nil
}

type testRuntime struct {
	pub  *testPublication
	c    domain.Config
	pid  int
	down bool
}

func (r *testRuntime) Observe(context.Context, domain.Config) (Observation, error) {
	o := observation(r.c, 1, r.down)
	o.Info.PID = r.pid
	for _, line := range strings.Split(string(r.pub.current), "\n") {
		if strings.HasPrefix(line, "  description ") {
			o.Info.Description = strings.TrimPrefix(line, "  description ")
		}
	}
	return o, nil
}

type testServices struct {
	state       ex.ServiceState
	calls       int
	fail, stale bool
	runtime     *testRuntime
}

func (s *testServices) Inspect(context.Context, ex.ServiceID) (ex.ServiceState, error) {
	return s.state, nil
}
func (s *testServices) Ensure(_ context.Context, id ex.ServiceID, a ex.ServiceAction) error {
	s.calls++
	if id != ex.HAProxyService {
		panic("foreign service")
	}
	if s.fail {
		return errors.New("reload failed")
	}
	s.state.Active = a != ex.Stop
	s.state.PID = 0
	if s.state.Active {
		s.state.PID = 100
		if !s.stale {
			s.runtime.pid++
		}
	}
	return nil
}
func observation(c domain.Config, g ns.Generation, down bool) Observation {
	o := Observation{Info: RuntimeInfo{PID: 101, Version: "2.8.30", Description: marker(c, g)}}
	for _, s := range c.NetworkServices.LoadBalancer.Services {
		o.Rows = append(o.Rows, StatRow{Object: "Frontend", Proxy: "fe_" + s.ID, Server: "FRONTEND", State: "OPEN", Total: 4, Requests: 5, RequestsReported: true})
	}
	for _, b := range c.NetworkServices.LoadBalancer.Backends {
		status := "UP"
		if down {
			status = "DOWN"
		}
		o.Rows = append(o.Rows, StatRow{Object: "Backend", Proxy: "be_" + b.ID, Server: "BACKEND", State: status})
		for _, s := range b.Servers {
			o.Rows = append(o.Rows, StatRow{Object: "Server", Proxy: "be_" + b.ID, Server: "srv_" + s.ID, State: status, LastChange: 1})
		}
	}
	return o
}

type harness struct {
	b        *Backend
	services *testServices
	pub      *testPublication
	runtime  *testRuntime
	run      *testRunner
	clock    *testClock
	guard    *testGuard
	secrets  testSecrets
	profile  *testProfile
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	a, e := state.NewArtifactStore(filepath.Join(dir, "artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	h := &harness{pub: &testPublication{}, run: &testRunner{}, clock: &testClock{boot: 1, now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)}, guard: &testGuard{}, secrets: testSecrets{}, profile: &testProfile{}}
	h.runtime = &testRuntime{pub: h.pub, c: fixture(), pid: 100}
	h.services = &testServices{state: ex.ServiceState{Loaded: true}, runtime: h.runtime}
	h.b, e = NewHAProxyBackend(Options{Runner: h.run, Services: h.services, Artifacts: a, Secrets: h.secrets, Clock: h.clock, Publisher: h.pub, Runtime: h.runtime, Installed: h.profile, Journal: &state.Journal{Path: filepath.Join(dir, "wal.json")}, Guard: h.guard, Profile: ProfileUbuntu28})
	if e != nil {
		t.Fatal(e)
	}
	if h.profile.calls != 0 || h.pub.stages != 0 || h.run.calls != 0 {
		t.Fatal("constructor performed IO")
	}
	return h
}
func (h *harness) wal(t *testing.T, old, target domain.Config, previous ns.Snapshot, p ns.Prepared) state.ActivationRecord {
	t.Helper()
	previousGeneration := uint64(previous.Generation)
	if previousGeneration == 0 {
		previousGeneration = 1
	}
	before, _, _, e := dataplane.PrepareNetworkServicesActivation(old, previousGeneration, dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	after, _, _, e := dataplane.PrepareNetworkServicesActivation(target, uint64(p.Generation), dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	guard := ns.Prepared{Subsystem: "guard", Digest: state.Digest([]byte("test closed guard")), Generation: p.Generation}
	r := state.ActivationRecord{Schema: 1, Phase: "LEGACY_APPLIED", PreviousGeneration: previousGeneration, TargetGeneration: uint64(p.Generation), PreviousConfig: old, TargetConfig: target, PreviousDataplane: before, TargetDataplane: after, Previous: []ns.Snapshot{previous}, Prepared: []ns.Prepared{p}, GuardPrevious: ns.Snapshot{Subsystem: "guard", Digest: state.Digest(nil)}, GuardClosed: guard, GuardTarget: guard, WrittenAt: h.clock.Now()}
	r.Ownership = ns.OwnershipPlan{Schema: 1, PreviousGeneration: previousGeneration, TargetGeneration: uint64(p.Generation), PreviousDigest: ns.ConfigDigest(old), TargetDigest: ns.ConfigDigest(target), PreviousManaged: domain.UsesNetworkServices(old), TargetManaged: domain.UsesNetworkServices(target)}
	if e = h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	return r
}
func (h *harness) start(t *testing.T) (domain.Config, ns.Snapshot, ns.Prepared, state.ActivationRecord) {
	t.Helper()
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := h.b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	old := fixture()
	old.NetworkServices = nil
	r := h.wal(t, old, c, previous, p)
	if _, e = h.b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = h.b.Verify(ctx, p); e != nil {
		t.Fatal(e)
	}
	return c, previous, p, r
}
func TestBackendPreflightAuthorizationAndApply(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := h.b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	if h.services.calls != 0 || h.pub.writes != 0 {
		t.Fatal("prepare changed active daemon")
	}
	if _, e = h.b.Apply(ctx, p); e == nil {
		t.Fatal("apply without WAL")
	}
	old := fixture()
	old.NetworkServices = nil
	h.wal(t, old, c, previous, p)
	h.guard.bad = true
	if _, e = h.b.Apply(ctx, p); e == nil || h.services.calls != 0 {
		t.Fatal("open admission accepted")
	}
	h.guard.bad = false
	c.NetworkServices.LoadBalancer.Services[0].Port = 19999
	if _, e = h.b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	if e = h.b.Verify(ctx, p); e != nil {
		t.Fatal(e)
	}
	s, e := h.b.Status(ctx)
	if e != nil || !s.Subsystem.Applied || !s.Subsystem.Operational || s.Services[0].Port != 18080 {
		t.Fatal(s, e)
	}
	h.runtime.down = true
	s, e = h.b.Status(ctx)
	if e != nil || !s.Subsystem.Applied || s.Subsystem.Operational || s.Subsystem.ReasonCode != "M5_BACKEND_UNAVAILABLE" {
		t.Fatal("DOWN confused with apply failure", s, e)
	}
}
func TestBackendSyntaxFailureAndInvalidSecretsHaveNoReload(t *testing.T) {
	h := newHarness(t)
	h.run.bad = true
	if _, e := h.b.Prepare(context.Background(), fixture(), 2); e == nil || strings.Contains(e.Error(), "PRIVATE_KEY_SENTINEL") {
		t.Fatal("native diagnostics escaped", e)
	}
	if h.pub.writes != 0 || h.services.calls != 0 {
		t.Fatal("syntax failure mutated runtime")
	}
	h.run.bad = false
	c := fixture()
	c.NetworkServices.LoadBalancer.Services[0].TLSMode = "TERMINATE"
	c.NetworkServices.LoadBalancer.Services[0].CertificateRef = "front@1"
	for _, raw := range [][]byte{nil, []byte("PRIVATE_KEY_SENTINEL")} {
		h.secrets[secretKey("front@1", ex.TLSCertificate)] = raw
		if _, e := h.b.Prepare(context.Background(), c, 2); e == nil || strings.Contains(e.Error(), "SENTINEL") {
			t.Fatal("invalid secret", e)
		}
	}
	if h.pub.writes != 0 || h.services.calls != 0 {
		t.Fatal("invalid key mutated runtime")
	}
}

func TestBackendRejectsWALWhosePreviousConfigDoesNotMatchAcceptedArtifact(t *testing.T) {
	h := newHarness(t)
	_, _, _, _ = h.start(t)
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	target := fixture()
	target.NetworkServices.LoadBalancer.MaxConnections = 256
	p, e := h.b.Prepare(ctx, target, 3)
	if e != nil {
		t.Fatal(e)
	}
	wrongPrevious := fixture()
	wrongPrevious.NetworkServices.LoadBalancer.Services[0].Port = 18089
	h.wal(t, wrongPrevious, target, previous, p)
	before := h.services.calls
	if _, e = h.b.Apply(ctx, p); e == nil || h.services.calls != before {
		t.Fatal("wrong previous listener scope authorized reload", e)
	}
}
func TestBackendRollbackAfterPartialReloadSurvivesReconstruction(t *testing.T) {
	h := newHarness(t)
	c, _, _, _ := h.start(t)
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	target := fixture()
	target.NetworkServices.LoadBalancer.MaxConnections = 256
	p, e := h.b.Prepare(ctx, target, 3)
	if e != nil {
		t.Fatal(e)
	}
	r := h.wal(t, c, target, previous, p)
	h.services.fail = true
	if _, e = h.b.Apply(ctx, p); e == nil {
		t.Fatal("reload failure accepted")
	}
	if _, e = h.b.Snapshot(ctx); e == nil {
		t.Fatal("uncertain state was snapshotted")
	}
	restarted, e := NewHAProxyBackend(h.b.opts)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Snapshot(ctx); e == nil {
		t.Fatal("partial publication adopted")
	}
	r.Phase = "COMPENSATING"
	if e = h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	h.services.fail = false
	if e = restarted.Restore(ctx, previous); e != nil {
		t.Fatal(e)
	}
	s, e := restarted.Status(ctx)
	if e != nil || !s.Subsystem.Applied || s.Services[0].Generation != 2 {
		t.Fatal(s, e)
	}
}

func TestPublishedHAProxyRecoveryRequiresSealedTargetAndClosedGuard(t *testing.T) {
	h := newHarness(t)
	_, _, p, r := h.start(t)
	ctx := context.Background()
	var err error
	restarted, err := NewHAProxyBackend(h.b.opts)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshot(p, true)
	if err := restarted.Restore(ctx, target); err == nil {
		t.Fatal("accepted a target restore before publication")
	}
	r.Phase = "PUBLISHED"
	if err := h.b.opts.Journal.Save(r); err != nil {
		t.Fatal(err)
	}
	h.guard.bad = true
	calls := h.services.calls
	if err := restarted.Restore(ctx, target); err == nil || h.services.calls != calls {
		t.Fatal("recovery changed the unit without a closed guard", err)
	}
	h.guard.bad = false
	if err := restarted.Restore(ctx, target); err != nil {
		t.Fatal(err)
	}
	if err := restarted.VerifyActive(ctx, target); err != nil {
		t.Fatal(err)
	}
}
func TestBackendRejectsStaleWorkerTamperingExpiryAndForeignRestore(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	p, e := h.b.Prepare(ctx, c, 2)
	if e != nil {
		t.Fatal(e)
	}
	old := fixture()
	old.NetworkServices = nil
	r := h.wal(t, old, c, previous, p)
	if e = h.b.Verify(ctx, p); e == nil {
		t.Fatal("verify before apply")
	}
	tampered := p
	tampered.Generation++
	if _, e = h.b.Apply(ctx, tampered); e == nil {
		t.Fatal("tampered generation")
	}
	h.clock.boot += int64(6 * time.Minute)
	if _, e = h.b.Apply(ctx, p); e == nil {
		t.Fatal("expired preflight")
	}
	h.clock.boot = 1
	if _, e = h.b.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	h.runtime.pid = 0
	short, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	if e = h.b.Verify(short, p); e == nil {
		t.Fatal("missing worker accepted")
	}
	r.Phase = "COMPENSATING"
	if e = h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	foreign := previous
	foreign.Digest = state.Digest([]byte("foreign"))
	if e = h.b.Restore(ctx, foreign); e == nil {
		t.Fatal("foreign restore")
	}
	if e = h.b.Restore(ctx, previous); e != nil {
		t.Fatal(e)
	}
	if h.services.state.Active {
		t.Fatal("initial rollback left listener active")
	}
}
func tlsMaterials(t *testing.T, now time.Time, dns string, expired bool) ([]byte, []byte) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "M5 isolated lab CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leafPub, leafKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		leaf.NotAfter = now.Add(-time.Minute)
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, key)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})...)
	return bundle, caPEM
}
func TestPrepareTLSChecksSANExpiryPurposeAndPrivateArtifacts(t *testing.T) {
	h := newHarness(t)
	c := fixture()
	s := &c.NetworkServices.LoadBalancer.Services[0]
	s.TLSMode = "TERMINATE"
	s.CertificateRef = "front@1"
	for _, tt := range []struct {
		dns         string
		expired, ok bool
	}{{"app.lab.test", false, true}, {"other.lab.test", false, false}, {"app.lab.test", true, false}} {
		cert, ca := tlsMaterials(t, h.clock.Now(), tt.dns, tt.expired)
		h.secrets[secretKey("front@1", ex.TLSCertificate)] = cert
		h.secrets[secretKey("ca@1", ex.TLSCA)] = ca
		c.NetworkServices.LoadBalancer.Backends[0].TLS = domain.BackendTLS{Enabled: true, CARef: "ca@1", ServerName: "origin.lab.test"}
		p, e := h.b.Prepare(context.Background(), c, 2)
		if (e == nil) != tt.ok {
			t.Fatal(tt, e)
		}
		if e == nil {
			raw, _ := json.Marshal(p)
			if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte("bytes")) {
				t.Fatal("secret in prepared handle")
			}
		}
	}
}
