package frr

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/observer"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

// Test-only transport for extracted packages in an already isolated lab. This
// exercises the Go backend, artifacts, runner argv, native reload, native status
// and kernel observer. It does NOT claim installed systemd/permission proof.
type nativeTransport struct{ root, dir string }

func (r nativeTransport) Run(ctx context.Context, c ex.Command) (ex.Result, error) {
	args := append([]string{}, c.Args...)
	for i, a := range args {
		switch a {
		case configDir + "/frr.conf":
			args[i] = filepath.Join(r.dir, "frr.conf")
		case configDir, socketDir, reloadDir:
			args[i] = r.dir
		case "/usr/bin":
			args[i] = filepath.Join(r.root, "usr/bin")
		}
	}
	program := ""
	switch c.Tool {
	case ex.VTYSH:
		program = filepath.Join(r.root, "usr/bin/vtysh")
	case ex.FRRReload:
		program = "python3"
		args = append([]string{filepath.Join(r.root, "usr/lib/frr/frr-reload.py")}, args...)
	case ex.IP:
		program = "/usr/sbin/ip"
	default:
		panic("unapproved lab tool")
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1", "PYTHONWARNINGS=ignore::SyntaxWarning", "LD_LIBRARY_PATH=" + r.root + "/usr/lib/x86_64-linux-gnu/frr:" + r.root + "/usr/lib/x86_64-linux-gnu"}
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	e := cmd.Run()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return ex.Result{Stdout: out.Bytes(), Stderr: errOut.Bytes(), HadStderr: errOut.Len() > 0, ExitCode: code}, e
}

type nativePublisher struct {
	testPublisher
	path string
}

func (p *nativePublisher) Publish(raw []byte) error {
	if err := p.testPublisher.Publish(raw); err != nil {
		return err
	}
	return os.WriteFile(p.path, raw, 0600)
}

func TestNativeBackendWithinIsolatedNamespace(t *testing.T) {
	dir, root := os.Getenv("NGFW_M5_NATIVE_DIRECTORY"), os.Getenv("NGFW_M5_PACKAGE_ROOT")
	if dir == "" || root == "" {
		t.Skip("opt-in extracted-package namespace lab")
	}
	ours, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	host, e := os.Readlink("/proc/1/ns/net")
	if e != nil || ours == host {
		t.Fatal("refusing appliance network namespace")
	}
	if !filepath.IsAbs(dir) || !filepath.IsAbs(root) {
		t.Fatal("absolute lab paths required")
	}
	artifacts, e := state.NewArtifactStore(filepath.Join(dir, "go-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	runner := nativeTransport{root: root, dir: dir}
	services := &testServices{state: ex.ServiceState{Loaded: true}}
	publisher := &nativePublisher{path: filepath.Join(dir, "frr.conf")}
	b, e := NewFRRBackend(Options{Runner: runner, Services: services, Artifacts: artifacts, Secrets: testSecrets{}, Observer: observer.IPObserver{Runner: runner}, Clock: ns.SystemClock{}, Publisher: publisher, Installed: &testProfile{}, Profile: ProfileUbuntu844})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if _, e = b.Snapshot(ctx); e != nil {
		t.Fatal(e)
	}
	p, e := b.Prepare(ctx, fixture(), 10)
	if e != nil {
		t.Fatal("native prepare", e)
	}
	if _, e = b.Apply(ctx, p); e != nil {
		t.Fatal("native apply", e)
	}
	if e = b.Verify(ctx, p); e != nil {
		t.Fatal("nonzero native live delta", e)
	}
	s, e := b.Status(ctx, domain.RoutingQuery{View: "summary"})
	if e != nil || s.Generation != 10 || len(s.BGPNeighbors) != 1 || s.BGPNeighbors[0].State != "Established" {
		t.Fatal("native schema status", s, e)
	}
	for _, view := range []string{"bgp-accepted", "bgp-advertised", "bgp-received"} {
		if s, e = b.Status(ctx, domain.RoutingQuery{View: view, PeerID: "router"}); e != nil || len(s.Routes) == 0 {
			t.Fatal(view, e)
		}
	}
	previous, e := b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.VerifyActive(ctx, previous); e != nil {
		t.Fatal("native accepted-config verification", e)
	}
	claim := resources.RouteClaim{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24"}, Owner: resources.SentinelManaged, Protocol: 200}
	if e = b.Reserve(ctx, []resources.RouteClaim{claim}); e != nil {
		t.Fatal("native reservation", e, errors.Unwrap(e))
	}
	if !bytes.Contains(publisher.data, []byte("permit 203.0.113.0/24\n")) {
		t.Fatal("missing exact reserve")
	}
	if e = b.Restore(ctx, previous); e != nil {
		t.Fatal("native restore", e)
	}
	if strings.Contains(string(publisher.data), "ngfw_reserved seq 30 permit 203.0.113.0/24") {
		t.Fatal("restore left transient guard")
	}
}
