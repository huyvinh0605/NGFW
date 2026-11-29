package haproxy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func fixture() domain.Config {
	c := config.Defaults()
	c.Zones = []domain.Zone{{ID: "wan"}, {ID: "dmz"}, {ID: "mgmt"}}
	c.Interfaces = []domain.Interface{
		{ID: "wan", SystemName: "wan0", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"192.0.2.2/24"}},
		{ID: "dmz", SystemName: "dmz0", ZoneID: "dmz", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"10.20.0.1/24"}},
		{ID: "mgmt", SystemName: "mgmt0", ZoneID: "mgmt", Mode: domain.InterfaceManagement, AdminState: true, IPv4Addresses: []string{"192.168.100.1/24"}},
	}
	c.Routes = nil
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, LoadBalancer: &domain.HAProxyConfig{
		Enabled: true,
		Services: []domain.HAProxyService{{ID: "web", ListenAddress: "192.0.2.2", Port: 18080, Mode: "HTTP", BackendID: "web", Log: true,
			Access: domain.ServiceAccess{SourceZones: []string{"wan"}, SourceCIDRs: []string{"192.0.2.0/24"}, InspectionMode: "DELIVERY_ONLY"},
			Rules:  []domain.ServiceRoute{{Priority: 20, Host: "app.lab.test", BackendID: "web"}, {Priority: 10, Host: "app.lab.test", PathPrefix: "/api", BackendID: "api"}}}},
		Backends: []domain.HAProxyBackend{
			{ID: "web", Mode: "HTTP", Servers: []domain.HAProxyServer{{ID: "one", Address: "10.20.0.10", Port: 18081}, {ID: "two", Address: "10.20.0.11", Port: 18081, Weight: 2}}, Health: domain.LBHealthCheck{Kind: "HTTP"}},
			{ID: "api", Mode: "HTTP", Algorithm: "LEAST_CONNECTIONS", Servers: []domain.HAProxyServer{{ID: "one", Address: "10.20.0.10", Port: 18082}}, Health: domain.LBHealthCheck{Kind: "HTTP"}},
		},
	}}
	return c
}
func TestRenderDeterministicDeliveryAndDefaults(t *testing.T) {
	c := fixture()
	before, _ := json.Marshal(c)
	raw, e := Render(c, RenderBindings{Generation: 10})
	if e != nil {
		t.Fatal(e, (config.Validator{}).Validate(c))
	}
	again, e := Render(c, RenderBindings{Generation: 10})
	after, _ := json.Marshal(c)
	if e != nil || !bytes.Equal(before, after) || !bytes.Equal(raw, again) {
		t.Fatal("mutation or nondeterminism", e)
	}
	s := string(raw)
	for _, w := range []string{"maxconn 2048", "hard-stop-after 30s", "timeout connect 3000ms", "timeout check 1000ms", "balance leastconn", "balance roundrobin", "http-check expect status 200", "weight 1 maxconn 1024 check inter 2000ms rise 2 fall 3", "use_backend be_api if r10_host r10_path", "bind 192.0.2.2:18080"} {
		if !strings.Contains(s, w) {
			t.Fatalf("missing %q", w)
		}
	}
	if strings.Index(s, "use_backend be_api") > strings.Index(s, "use_backend be_web") {
		t.Fatal("rule priority ignored")
	}
	for _, bad := range []string{"verify none", "0.0.0.0:", "http-request allow", "option httplog", "%r", "%HU", "daemon\n", "chroot "} {
		if strings.Contains(s, bad) {
			t.Fatal("unexpected directive", bad)
		}
	}
	if os.Getenv("NGFW_M5_UPDATE_GOLDEN") == "1" {
		if e := os.WriteFile("testdata/expected.cfg", raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	want, e := os.ReadFile("testdata/expected.cfg")
	if e != nil || !bytes.Equal(want, raw) {
		t.Fatal("golden mismatch", e)
	}
	if dir := os.Getenv("NGFW_M5_RENDER_FIXTURE_DIR"); dir != "" {
		if e := os.WriteFile(filepath.Join(dir, "haproxy.cfg"), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRenderTLSAlgorithmsAndSafeSelectors(t *testing.T) {
	c := fixture()
	lb := c.NetworkServices.LoadBalancer
	lb.Services[0].TLSMode = "TERMINATE"
	lb.Services[0].CertificateRef = "front@1"
	lb.Services[0].Rules[0].SNI = "app.lab.test"
	lb.Backends[0].Algorithm = "SOURCE_HASH"
	lb.Backends[0].TLS = domain.BackendTLS{Enabled: true, CARef: "root@1", ServerName: "origin.lab.test"}
	lb.Backends[0].Servers[0].ProxyProtocol = "V2"
	lb.Backends[0].Servers[1].ProxyProtocol = "V1"
	lb.Backends[0].Health.Port = 18444
	lb.Services[0].Rules[1].PathPrefix = `/a"b'$HOME`
	b := RenderBindings{Generation: 4, Certificates: map[string]string{"front@1": "/private/front.pem"}, CAs: map[string]string{"root@1": "/private/ca.pem"}}
	raw, e := Render(c, b)
	if e != nil {
		t.Fatal(e)
	}
	for _, w := range []string{"ssl crt /private/front.pem alpn h2,http/1.1", "ssl_fc_sni -i app.lab.test", "balance source", "hash-type consistent", "verify required ca-file /private/ca.pem verifyhost origin.lab.test sni str(origin.lab.test) check-sni origin.lab.test", "send-proxy-v2", "send-proxy", `path -m beg -- "/a\"b'\$HOME"`, " port 18444"} {
		if !strings.Contains(string(raw), w) {
			t.Fatalf("missing %q in %s", w, raw)
		}
	}
	delete(b.Certificates, "front@1")
	if out, e := Render(c, b); e == nil || out != nil {
		t.Fatal("missing certificate accepted")
	}
}
func TestRenderPassthroughAndBoundRedirect(t *testing.T) {
	c := fixture()
	lb := c.NetworkServices.LoadBalancer
	s := lb.Services[0]
	s.ID = "secure"
	s.Port = 18443
	s.TLSMode = "TERMINATE"
	s.CertificateRef = "front@1"
	lb.Services[0].RedirectHTTPSServiceID = "secure"
	lb.Services = append(lb.Services, s)
	raw, e := Render(c, RenderBindings{Generation: 1, Certificates: map[string]string{"front@1": "/private/front.pem"}})
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(raw), "redirect prefix https://%[req.hdr(host),field(1,:)]:18443 code 308 if redirect_host_count redirect_host_valid") {
		t.Fatal("unsafe redirect", string(raw))
	}
	lb.Services = []domain.HAProxyService{s}
	lb.Services[0].Mode = "TCP"
	lb.Services[0].TLSMode = "PASSTHROUGH"
	lb.Services[0].CertificateRef = ""
	lb.Services[0].Rules = []domain.ServiceRoute{{Priority: 1, SNI: "a.lab.test", BackendID: "api"}}
	for i := range lb.Backends {
		lb.Backends[i].Mode = "TCP"
		lb.Backends[i].Health.Kind = "TCP"
	}
	raw, e = Render(c, RenderBindings{Generation: 1})
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(raw), "req.ssl_sni -i a.lab.test") || !strings.Contains(string(raw), "tcp-request inspect-delay 5s") || strings.Contains(string(raw), "ssl crt") {
		t.Fatal("incorrect passthrough")
	}
}
func TestRenderRejectsUntrustedIntentAndBindings(t *testing.T) {
	for _, mutate := range []func(*domain.Config){
		func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].ListenAddress = "0.0.0.0" },
		func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].Rules[0].Host = "app\nbackend evil" },
		func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].Rules[0].PathPrefix = "/a\vbackend" },
		func(c *domain.Config) { c.NetworkServices.LoadBalancer.Backends[0].Health.URI = "/a\x7f" },
		func(c *domain.Config) { c.RequestGate = &domain.RequestGateConfig{Enabled: true} },
	} {
		c := fixture()
		mutate(&c)
		if raw, e := Render(c, RenderBindings{Generation: 1}); e == nil || raw != nil {
			t.Fatal("unsafe intent accepted")
		}
	}
	for _, dir := range []string{"relative", "/tmp/a/../b", "/tmp/a b", "/tmp/$ENV", strings.Repeat("/a", 60)} {
		if raw, e := Render(fixture(), RenderBindings{Generation: 1, RuntimeDirectory: dir}); e == nil || raw != nil {
			t.Fatal("unsafe binding accepted", dir)
		}
	}
}
