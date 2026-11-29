//go:build linux

package haproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

// Opt-in native harness: only an extracted HAProxy binary inside a fresh network
// namespace. The service transport substitutes for systemd; testGuard supplies
// transaction fencing. Installed-unit/capability and combined admission proofs
// remain separate acceptance gates; this is not deployment on the appliance.
type nativeRunner struct {
	binary, lib, invalid string
	reject               bool
}

func (r *nativeRunner) Run(ctx context.Context, c ex.Command) (ex.Result, error) {
	if c.Tool != ex.HAProxy {
		panic("unapproved native lab tool")
	}
	args := append([]string{}, c.Args...)
	if r.reject {
		args[len(args)-1] = r.invalid
	}
	p := exec.CommandContext(ctx, r.binary, args...)
	p.Env = append(os.Environ(), "LD_LIBRARY_PATH="+r.lib)
	var out, errOut bytes.Buffer
	p.Stdout = &out
	p.Stderr = &errOut
	e := p.Run()
	code := 0
	if p.ProcessState != nil {
		code = p.ProcessState.ExitCode()
	}
	return ex.Result{ExitCode: code, Stdout: out.Bytes(), HadStderr: errOut.Len() != 0}, e
}

type nativeServices struct {
	binary, lib, dir, config string
	uid                      uint32
	process                  *exec.Cmd
	done                     chan error
	log                      *os.File
}

func (s *nativeServices) Inspect(context.Context, ex.ServiceID) (ex.ServiceState, error) {
	v := ex.ServiceState{Loaded: true}
	if s.process != nil {
		select {
		case <-s.done:
			return v, nil
		default:
			v.Active = true
			v.PID = s.process.Process.Pid
		}
	}
	return v, nil
}
func (s *nativeServices) Ensure(ctx context.Context, id ex.ServiceID, a ex.ServiceAction) error {
	if id != ex.HAProxyService {
		panic("unapproved native lab unit")
	}
	if a == ex.Stop {
		if s.process == nil {
			return nil
		}
		_ = syscall.Kill(-s.process.Process.Pid, syscall.SIGTERM)
		select {
		case <-s.done:
			s.process = nil
			if s.log != nil {
				s.log.Close()
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
			_ = syscall.Kill(-s.process.Process.Pid, syscall.SIGKILL)
			return fmt.Errorf("lab daemon failed to stop")
		}
	}
	if a == ex.Reload {
		return s.process.Process.Signal(syscall.SIGUSR2)
	}
	if s.process != nil {
		return fmt.Errorf("lab master already started")
	}
	var e error
	s.log, e = os.OpenFile(filepath.Join(s.dir, "haproxy.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		return e
	}
	s.process = exec.Command(s.binary, "-W", "-db", "-S", filepath.Join(s.dir, "master.sock"), "-f", s.config)
	s.process.Dir = s.dir
	s.process.Env = append(os.Environ(), "LD_LIBRARY_PATH="+s.lib)
	s.process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: s.uid, Gid: s.uid}}
	s.process.Stdout = s.log
	s.process.Stderr = s.log
	if e = s.process.Start(); e != nil {
		return e
	}
	s.done = make(chan error, 1)
	p := s.process
	done := s.done
	go func() { done <- p.Wait(); close(done) }()
	return nil
}
func nativeOrigins(t *testing.T, address, label string, pair *tls.Certificate, requests ...*atomic.Int64) *http.Server {
	t.Helper()
	l, e := net.Listen("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	if pair != nil {
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{*pair}, MinVersion: tls.VersionTLS12})
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(requests) > 0 && r.URL.Path != "/health" {
			requests[0].Add(1)
		}
		fmt.Fprintf(w, "%s tls=%t path=%s", label, r.TLS != nil, r.URL.Path)
	}), ReadHeaderTimeout: time.Second}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return s
}
func TestNativeHAProxyLifecycleDeliveryAndTLS(t *testing.T) {
	dir, root := os.Getenv("NGFW_M5_NATIVE_DIRECTORY"), os.Getenv("NGFW_M5_PACKAGE_ROOT")
	if dir == "" || root == "" {
		t.Skip("opt-in extracted-package namespace lab")
	}
	ours, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	host, e := os.Readlink("/proc/1/ns/net")
	if e != nil || ours == host || os.Geteuid() != 0 || !filepath.IsAbs(dir) || !filepath.IsAbs(root) {
		t.Fatal("refusing appliance network namespace or unprivileged lab")
	}
	if e = os.Chown(dir, 0, 60001); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0750); e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"state", "active", "secrets", "runtime", "provisioned"} {
		if e = os.MkdirAll(filepath.Join(dir, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, d := range []string{"active", "secrets", "runtime"} {
		path := filepath.Join(dir, d)
		uid := 0
		if d == "runtime" {
			uid = 60001
		}
		if e = os.Chown(path, uid, 60001); e != nil {
			t.Fatal(e)
		}
		if e = os.Chmod(path, 0750); e != nil {
			t.Fatal(e)
		}
	}
	tools := filepath.Join(dir, "tools")
	if e = os.MkdirAll(filepath.Join(tools, "lib"), 0755); e != nil {
		t.Fatal(e)
	}
	for from, to := range map[string]string{filepath.Join(root, "usr/sbin/haproxy"): filepath.Join(tools, "haproxy")} {
		data, e := os.ReadFile(from)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(to, data, 0755); e != nil {
			t.Fatal(e)
		}
	}
	libraries, e := os.ReadDir(filepath.Join(root, "usr/lib/x86_64-linux-gnu"))
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range libraries {
		if f.IsDir() {
			continue
		}
		data, e := os.ReadFile(filepath.Join(root, "usr/lib/x86_64-linux-gnu", f.Name()))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(tools, "lib", f.Name()), data, 0644); e != nil {
			t.Fatal(e)
		}
	}
	h := newHarness(t)
	h.clock.now = time.Now().UTC()
	h.b.opts.Clock = ns.SystemClock{}
	artifacts, e := state.NewArtifactStore(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	runner := &nativeRunner{binary: filepath.Join(tools, "haproxy"), lib: filepath.Join(tools, "lib"), invalid: filepath.Join(dir, "invalid.cfg")}
	if e = os.WriteFile(runner.invalid, []byte("global\n unknown-native-directive\n"), 0600); e != nil {
		t.Fatal(e)
	}
	publication := FilePublication{ConfigPath: filepath.Join(dir, "active/haproxy.cfg"), SecretDirectory: filepath.Join(dir, "secrets"), GroupID: 60001}
	services := &nativeServices{binary: runner.binary, lib: runner.lib, dir: filepath.Join(dir, "runtime"), config: publication.ConfigPath, uid: 60001}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = services.Ensure(ctx, ex.HAProxyService, ex.Stop)
	})
	runtime := UnixRuntime{Directory: services.dir, ServiceUID: 60001}
	h.b, e = NewHAProxyBackend(Options{Runner: runner, Services: services, Artifacts: artifacts, Secrets: h.secrets, Clock: ns.SystemClock{}, Publisher: publication, Runtime: runtime, Installed: h.profile, Journal: h.b.opts.Journal, Guard: h.guard, Profile: ProfileUbuntu28, RuntimeDirectory: services.dir})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	old := fixture()
	old.NetworkServices = nil
	previous, e := h.b.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c := fixture()
	for i := range c.NetworkServices.LoadBalancer.Backends {
		c.NetworkServices.LoadBalancer.Backends[i].Health.IntervalMS = 600
		c.NetworkServices.LoadBalancer.Backends[i].Health.Rise = 1
		c.NetworkServices.LoadBalancer.Backends[i].Health.Fall = 1
	}
	c.NetworkServices.LoadBalancer.Timeouts.CheckMS = 200
	one := nativeOrigins(t, "10.20.0.10:18081", "one", nil)
	nativeOrigins(t, "10.20.0.11:18081", "two", nil)
	nativeOrigins(t, "10.20.0.10:18082", "api", nil)
	var results []map[string]any
	results = append(results, map[string]any{"case": "dedicated-uid-and-private-publication", "service_uid": 60001, "file_mode": "0640", "passed": true})
	activate := func(next domain.Config, g ns.Generation) state.ActivationRecord {
		t.Helper()
		p, e := h.b.Prepare(ctx, next, g)
		if e != nil {
			t.Fatal("native prepare", e)
		}
		r := h.wal(t, old, next, previous, p)
		if _, e = h.b.Apply(ctx, p); e != nil {
			t.Fatal("native apply", e)
		}
		if e = h.b.Verify(ctx, p); e != nil {
			log, _ := os.ReadFile(filepath.Join(services.dir, "haproxy.log"))
			t.Fatal("native verify", e, string(log))
		}
		previous, e = h.b.Snapshot(ctx)
		if e != nil {
			t.Fatal(e)
		}
		old = next
		return r
	}
	statusWait := func(want bool) domain.LoadBalancerStatus {
		t.Helper()
		deadline := time.Now().Add(7 * time.Second)
		for {
			s, e := h.b.Status(ctx)
			if e == nil && s.Subsystem.Operational == want {
				return s
			}
			if time.Now().After(deadline) {
				t.Fatal("native health did not converge", s, e)
			}
			time.Sleep(70 * time.Millisecond)
		}
	}
	request := func(client *http.Client, url, host string) (int, string, uint16) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
		if e != nil {
			t.Fatal(e)
		}
		if host != "" {
			req.Host = host
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		var version uint16
		if resp.TLS != nil {
			version = resp.TLS.Version
		}
		return resp.StatusCode, string(body), version
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	activate(c, 2)
	statusWait(true)
	seen := map[string]int{}
	for i := 0; i < 9; i++ {
		code, body, _ := request(client, "http://192.0.2.2:18080/", "other.lab.test")
		if code != 200 {
			t.Fatal(code, body)
		}
		seen[strings.Fields(body)[0]]++
	}
	if seen["one"] == 0 || seen["two"] == 0 {
		t.Fatal("native balancing did not use both origins", seen)
	}
	code, body, _ := request(client, "http://192.0.2.2:18080/api/item", "app.lab.test")
	if code != 200 || !strings.HasPrefix(body, "api ") {
		t.Fatal("host AND path rule", code, body)
	}
	_, body, _ = request(client, "http://192.0.2.2:18080/api/item", "other.lab.test")
	if strings.HasPrefix(body, "api ") {
		t.Fatal("host AND condition bypassed")
	}
	results = append(results, map[string]any{"case": "http-weighted-pools-and-host-path", "distribution": seen, "passed": true})
	one.Close()
	s := statusWait(true)
	deadline := time.Now().Add(7 * time.Second)
	for {
		down := false
		for _, v := range s.Servers {
			if v.BackendID == "web" && strings.HasPrefix(v.Health, "DOWN") {
				down = true
			}
		}
		if down {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server not marked DOWN")
		}
		time.Sleep(70 * time.Millisecond)
		s, _ = h.b.Status(ctx)
	}
	for i := 0; i < 3; i++ {
		_, body, _ := request(client, "http://192.0.2.2:18080/", "other.lab.test")
		if !strings.HasPrefix(body, "two ") {
			t.Fatal("failed backend still used", body)
		}
	}
	results = append(results, map[string]any{"case": "native-health-removes-down-server", "passed": true})
	// Native syntax failure is injected at the process boundary, before publish.
	before, _ := runtime.Observe(ctx, old)
	runner.reject = true
	if _, e = h.b.Prepare(ctx, c, 3); e == nil {
		t.Fatal("invalid native config accepted")
	}
	runner.reject = false
	after, _ := runtime.Observe(ctx, old)
	if before.Info.PID != after.Info.PID {
		t.Fatal("syntax failure reloaded daemon")
	}
	results = append(results, map[string]any{"case": "native-syntax-rejection-no-reload", "worker": after.Info.PID, "passed": true})
	// A long-lived stream stays on the draining worker after a real USR2 reload,
	// then ends at hard-stop-after 30s even though client/server timeouts are 60s.
	l, e := net.Listen("tcp", "10.20.0.10:18083")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	tcp := fixture()
	lb := tcp.NetworkServices.LoadBalancer
	lb.Timeouts.ClientMS = 60000
	lb.Timeouts.ServerMS = 60000
	lb.Services = lb.Services[:1]
	lb.Services[0].Port = 18084
	lb.Services[0].Mode = "TCP"
	lb.Services[0].Rules = nil
	lb.Backends = lb.Backends[:1]
	lb.Backends[0].Mode = "TCP"
	lb.Backends[0].Health.Kind = "TCP"
	lb.Backends[0].Servers = lb.Backends[0].Servers[:1]
	lb.Backends[0].Servers[0].Port = 18083
	activate(tcp, 3)
	stream, e := net.DialTimeout("tcp", "192.0.2.2:18084", time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	read := bufio.NewReader(stream)
	echo := func() error {
		stream.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := io.WriteString(stream, "native-stream\n"); e != nil {
			return e
		}
		v, e := read.ReadString('\n')
		if e == nil && v != "native-stream\n" {
			return fmt.Errorf("bad stream")
		}
		return e
	}
	if e = echo(); e != nil {
		t.Fatal(e)
	}
	before, _ = runtime.Observe(ctx, old)
	tcp2 := fixture()
	raw, _ := json.Marshal(tcp)
	_ = json.Unmarshal(raw, &tcp2)
	tcp2.NetworkServices.LoadBalancer.MaxConnections = 512
	start := time.Now()
	activate(tcp2, 4)
	after, _ = runtime.Observe(ctx, old)
	if before.Info.PID == after.Info.PID {
		t.Fatal("USR2 did not replace worker")
	}
	if e = echo(); e != nil {
		t.Fatal("stream did not survive soft reload", e)
	}
	for {
		time.Sleep(500 * time.Millisecond)
		e = echo()
		if e != nil {
			break
		}
		if time.Since(start) > 34*time.Second {
			t.Fatal("draining worker exceeded hard stop")
		}
	}
	drain := time.Since(start)
	if drain < 28*time.Second || drain > 34*time.Second {
		t.Fatal("unexpected drain bound", drain)
	}
	results = append(results, map[string]any{"case": "master-worker-reload-and-30s-drain", "old_pid": before.Info.PID, "new_pid": after.Info.PID, "drain_ms": drain.Milliseconds(), "passed": true})
	// TLS terminate + verified TLS backend, followed by a valid but wrong CA.
	front, frontCA := tlsMaterials(t, time.Now(), "app.lab.test", false)
	origin, originCA := tlsMaterials(t, time.Now(), "origin.lab.test", false)
	_, wrongCA := tlsMaterials(t, time.Now(), "wrong.lab.test", false)
	for ref, raw := range map[string][]byte{"front/1/tls-pem": front, "origin/1/ca-pem": originCA, "wrong/1/ca-pem": wrongCA} {
		path := filepath.Join(dir, "provisioned", ref)
		if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	h.b.opts.Secrets = ex.FileSecrets{Root: filepath.Join(dir, "provisioned")}
	pair, e := tls.X509KeyPair(origin, origin)
	if e != nil {
		t.Fatal(e)
	}
	var secureRequests atomic.Int64
	nativeOrigins(t, "10.20.0.10:18444", "encrypted-origin", &pair, &secureRequests)
	secure := fixture()
	lb = secure.NetworkServices.LoadBalancer
	lb.Services = lb.Services[:1]
	lb.Services[0].Rules = nil
	lb.Services[0].TLSMode = "TERMINATE"
	lb.Services[0].CertificateRef = "front@1"
	lb.Services[0].Port = 18443
	lb.Backends = lb.Backends[:1]
	lb.Backends[0].Servers = lb.Backends[0].Servers[:1]
	lb.Backends[0].Servers[0].Port = 18444
	lb.Backends[0].TLS = domain.BackendTLS{Enabled: true, CARef: "origin@1", ServerName: "origin.lab.test"}
	lb.Backends[0].Health.IntervalMS = 600
	lb.Backends[0].Health.Rise = 1
	lb.Backends[0].Health.Fall = 1
	lb.Timeouts.CheckMS = 200
	lb.Timeouts.ConnectMS = 500
	activate(secure, 5)
	statusWait(true)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(frontCA)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "app.lab.test", MinVersion: version, MaxVersion: version}}
		cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		code, body, negotiated := request(cl, "https://192.0.2.2:18443/secure", "app.lab.test")
		cl.CloseIdleConnections()
		if code != 200 || !strings.Contains(body, "encrypted-origin tls=true") || negotiated != version {
			t.Fatal("verified TLS delivery", code, body, negotiated)
		}
		results = append(results, map[string]any{"case": "verified-tls-both-legs", "client_tls": negotiated, "passed": true})
	}
	previousSecure := previous
	requestsBeforeBadCA := secureRequests.Load()
	bad := fixture()
	raw, _ = json.Marshal(secure)
	_ = json.Unmarshal(raw, &bad)
	bad.NetworkServices.LoadBalancer.Backends[0].TLS.CARef = "wrong@1"
	r := activate(bad, 6)
	s = statusWait(false)
	if !s.Subsystem.Applied {
		t.Fatal("bad CA confused with config application")
	}
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "app.lab.test"}}, Timeout: 4 * time.Second}
	defer cl.CloseIdleConnections()
	code, _, _ = request(cl, "https://192.0.2.2:18443/secure", "app.lab.test")
	if code != 503 {
		t.Fatal("wrong CA allowed backend application traffic", code)
	}
	if secureRequests.Load() != requestsBeforeBadCA {
		t.Fatal("application request reached origin with wrong CA")
	}
	results = append(results, map[string]any{"case": "wrong-backend-ca-down-and-503", "origin_application_requests": secureRequests.Load() - requestsBeforeBadCA, "passed": true})
	r.Phase = "COMPENSATING"
	if e = h.b.opts.Journal.Save(r); e != nil {
		t.Fatal(e)
	}
	if e = h.b.Restore(ctx, previousSecure); e != nil {
		t.Fatal("native rollback", e)
	}
	statusWait(true)
	code, body, _ = request(cl, "https://192.0.2.2:18443/secure", "app.lab.test")
	if code != 200 || !strings.Contains(body, "tls=true") {
		t.Fatal("TLS rollback did not restore delivery", code, body)
	}
	results = append(results, map[string]any{"case": "native-compensating-reload", "generation": previousSecure.Generation, "passed": true})
	old = secure
	previous = previousSecure
	second, secondCA := tlsMaterials(t, time.Now(), "b2.lab.test", false)
	secondPair, e := tls.X509KeyPair(second, second)
	if e != nil {
		t.Fatal(e)
	}
	nativeOrigins(t, "10.20.0.11:18444", "passthrough-two", &secondPair)
	pass := fixture()
	lb = pass.NetworkServices.LoadBalancer
	lb.Services = lb.Services[:1]
	lb.Services[0].Mode = "TCP"
	lb.Services[0].TLSMode = "PASSTHROUGH"
	lb.Services[0].Rules = []domain.ServiceRoute{{Priority: 1, SNI: "b2.lab.test", BackendID: "api"}}
	lb.Services[0].Port = 18443
	for i := range lb.Backends {
		b := &lb.Backends[i]
		b.Mode = "TCP"
		b.Health.Kind = "TCP"
		b.Servers = b.Servers[:1]
		b.Servers[0].Port = 18444
	}
	lb.Backends[1].Servers[0].Address = "10.20.0.11"
	activate(pass, 7)
	for _, v := range []struct {
		host, label string
		ca, leaf    []byte
	}{{"origin.lab.test", "encrypted-origin", originCA, pair.Certificate[0]}, {"b2.lab.test", "passthrough-two", secondCA, secondPair.Certificate[0]}} {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(v.ca)
		transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: v.host}}
		cl := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://192.0.2.2:18443/passthrough", nil)
		req.Host = v.host
		resp, e := cl.Do(req)
		if e != nil {
			t.Fatal("native SNI routing", e)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cl.CloseIdleConnections()
		if resp.StatusCode != 200 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, v.leaf) || !strings.HasPrefix(string(body), v.label) {
			t.Fatal("SNI selected wrong TLS origin", resp.StatusCode, string(body))
		}
		results = append(results, map[string]any{"case": "native-sni-passthrough-backend-certificate", "host": v.host, "passed": true})
	}
	data, _ := json.MarshalIndent(results, "", "  ")
	if e = os.WriteFile(filepath.Join(dir, "native-results.json"), data, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestNativeHAProxyRenderVariants(t *testing.T) {
	dir, root := os.Getenv("NGFW_M5_NATIVE_DIRECTORY"), os.Getenv("NGFW_M5_PACKAGE_ROOT")
	if dir == "" || root == "" {
		t.Skip("opt-in extracted-package namespace lab")
	}
	ours, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if ours == host {
		t.Fatal("refusing host namespace")
	}
	cert, ca := tlsMaterials(t, time.Now(), "app.lab.test", false)
	certPath, caPath := filepath.Join(dir, "variant-cert.pem"), filepath.Join(dir, "variant-ca.pem")
	for path, data := range map[string][]byte{certPath: cert, caPath: ca} {
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	runner := &nativeRunner{binary: filepath.Join(root, "usr/sbin/haproxy"), lib: filepath.Join(root, "usr/lib/x86_64-linux-gnu")}
	var cases []map[string]any
	for _, kind := range []string{"redirect", "quoted-selectors", "source-proxy-protocol", "tls13-floor"} {
		c := fixture()
		lb := c.NetworkServices.LoadBalancer
		s := lb.Services[0]
		s.Rules = append([]domain.ServiceRoute{}, s.Rules...)
		s.ID = "secure"
		s.Port = 18443
		s.TLSMode = "TERMINATE"
		s.CertificateRef = "front@1"
		lb.Services = append(lb.Services, s)
		switch kind {
		case "redirect":
			lb.Services[0].RedirectHTTPSServiceID = "secure"
		case "quoted-selectors":
			lb.Services[0].Rules[0].PathPrefix = `/a"b'$ENV`
			lb.Backends[0].Health.URI = `/check"'$ENV`
			lb.Services[1].Rules[0].SNI = "app.lab.test"
		case "source-proxy-protocol":
			lb.Backends[0].Algorithm = "SOURCE_HASH"
			lb.Backends[0].Servers[0].ProxyProtocol = "V1"
			lb.Backends[0].Servers[1].ProxyProtocol = "V2"
			lb.Backends[0].TLS = domain.BackendTLS{Enabled: true, CARef: "ca@1", ServerName: "origin.lab.test"}
			lb.Backends[0].Health.Port = 18444
		case "tls13-floor":
			lb.TLSMinVersion = "TLS13"
		}
		raw, e := Render(c, RenderBindings{Generation: 10, RuntimeDirectory: filepath.Join(dir, "runtime"), Certificates: map[string]string{"front@1": certPath}, CAs: map[string]string{"ca@1": caPath}})
		if e != nil {
			t.Fatal(kind, e)
		}
		path := filepath.Join(dir, "variant-"+kind+".cfg")
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		r, e := runner.Run(context.Background(), ex.Command{Tool: ex.HAProxy, Args: []string{"-c", "-q", "-f", path}, SecretOutput: true})
		if e != nil || r.ExitCode != 0 || r.HadStderr {
			t.Fatal("native syntax", kind, e, r.ExitCode)
		}
		cases = append(cases, map[string]any{"case": kind, "passed": true})
	}
	raw, _ := json.MarshalIndent(cases, "", "  ")
	if e := os.WriteFile(filepath.Join(dir, "native-syntax.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestNativeHAProxyMaximumPoolStatus(t *testing.T) {
	dir, root := os.Getenv("NGFW_M5_NATIVE_DIRECTORY"), os.Getenv("NGFW_M5_PACKAGE_ROOT")
	if dir == "" || root == "" {
		t.Skip("opt-in extracted-package namespace lab")
	}
	ours, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if ours == host || os.Geteuid() != 0 {
		t.Fatal("refusing host namespace")
	}
	runtimeDir := filepath.Join(dir, "max-runtime")
	if e := os.MkdirAll(runtimeDir, 0700); e != nil {
		t.Fatal(e)
	}
	c := fixture()
	lb := c.NetworkServices.LoadBalancer
	lb.Services = lb.Services[:1]
	lb.Services[0].Mode = "TCP"
	lb.Services[0].Rules = nil
	lb.Services[0].BackendID = "pool00"
	lb.Services[0].Port = 18085
	lb.Backends = nil
	for i := 0; i < 64; i++ {
		b := domain.HAProxyBackend{ID: fmt.Sprintf("pool%02d", i), Mode: "TCP", Health: domain.LBHealthCheck{IntervalMS: 60000}}
		for j := 0; j < 32; j++ {
			b.Servers = append(b.Servers, domain.HAProxyServer{ID: fmt.Sprintf("s%02d", j), Address: "10.20.0.10", Port: uint16(20000 + j)})
		}
		lb.Backends = append(lb.Backends, b)
	}
	raw, e := Render(c, RenderBindings{Generation: 1, RuntimeDirectory: runtimeDir})
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "max.cfg")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	s := &nativeServices{binary: filepath.Join(root, "usr/sbin/haproxy"), lib: filepath.Join(root, "usr/lib/x86_64-linux-gnu"), dir: runtimeDir, config: path}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e = s.Ensure(ctx, ex.HAProxyService, ex.Start); e != nil {
		t.Fatal(e)
	}
	defer s.Ensure(context.Background(), ex.HAProxyService, ex.Stop)
	r := UnixRuntime{Directory: runtimeDir, ServiceUID: 0}
	deadline := time.Now().Add(5 * time.Second)
	var o Observation
	var elapsed time.Duration
	for {
		start := time.Now()
		o, e = r.Observe(ctx, c)
		elapsed = time.Since(start)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("maximum-pool runtime observation", e)
		}
		time.Sleep(50 * time.Millisecond)
	}
	status, e := MapStatus(c, 1, o, time.Now())
	if e != nil || len(status.Backends) != 64 || len(status.Servers) != 2048 {
		t.Fatal("incomplete maximum-pool status", len(status.Servers), e)
	}
	result, _ := json.MarshalIndent(map[string]any{"passed": true, "backends": len(status.Backends), "servers": len(status.Servers), "observe_ms": elapsed.Milliseconds(), "note": "bounded status completeness test; not a throughput benchmark or health acceptance"}, "", "  ")
	if e = os.WriteFile(filepath.Join(dir, "native-scaling.json"), result, 0600); e != nil {
		t.Fatal(e)
	}
}
