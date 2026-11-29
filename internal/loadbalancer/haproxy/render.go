// Package haproxy implements the bounded HAProxy 2.8 delivery profile. Firewall
// admission belongs to the engine's nft guard, never to these delivery ACLs.
package haproxy

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const RuntimeDirectory = "/run/ngfw-m5/haproxy"

// Bindings are supplied by the installed adapter, not by Candidate or the API.
// A lab may select its private socket directory without rewriting rendered intent.
type RenderBindings struct {
	Generation       ns.Generation
	RuntimeDirectory string
	Certificates     map[string]string
	CAs              map[string]string
}

var protectedPath = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

func safeFile(p string) bool {
	return len(p) < 1000 && protectedPath.MatchString(p) && path.Clean(p) == p && p != "/"
}
func enabled(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.LoadBalancer != nil && c.NetworkServices.LoadBalancer.Enabled
}
func value[T ~uint8 | ~uint16 | ~uint32](n, fallback T) T {
	if n == 0 {
		return fallback
	}
	return n
}
func marker(c domain.Config, g ns.Generation) string {
	return fmt.Sprintf("ngfw-m5-%d-%s", g, ns.ConfigDigest(c))
}

// quote escapes HAProxy's configuration tokenizer, including environment
// expansion. Values are not log-format strings and must never be used as such.
func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`)
	return `"` + r.Replace(s) + `"`
}

func Render(c domain.Config, b RenderBindings) ([]byte, error) {
	if b.Generation == 0 || len((config.Validator{}).Validate(c)) > 0 {
		return nil, errors.New("M5_FIELD_INVALID: HAProxy intent")
	}
	dir := b.RuntimeDirectory
	if dir == "" {
		dir = RuntimeDirectory
	}
	// sockaddr_un.sun_path is 108 bytes on the selected Linux profile.
	if !safeFile(dir) || len(dir+"/admin.sock") > 100 {
		return nil, errors.New("M5_FIELD_INVALID: HAProxy runtime directory")
	}
	l := c.NetworkServices
	var lb domain.HAProxyConfig
	if l != nil && l.LoadBalancer != nil {
		lb = *l.LoadBalancer
	}
	var out bytes.Buffer
	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	floor := "TLSv1.2"
	if lb.TLSMinVersion == "TLS13" {
		floor = "TLSv1.3"
	}
	line("# Generated M5 DELIVERY_ONLY; local admission is engine-owned.")
	line("global")
	line("  description %s", marker(c, b.Generation))
	line("  nbthread 1")
	line("  maxconn %d", value(lb.MaxConnections, 2048))
	line("  hard-stop-after 30s")
	line("  stats socket %s mode 660 level admin expose-fd listeners", dir+"/admin.sock")
	line("  stats timeout 2s")
	line("  log stdout format raw local0 %s", map[string]string{"": "info", "INFO": "info", "WARNING": "warning", "ERROR": "err"}[lb.LogLevel])
	ciphers := "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
	suites := "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
	for _, side := range []string{"bind", "server"} {
		line("  ssl-default-%s-options ssl-min-ver %s no-tls-tickets", side, floor)
		line("  ssl-default-%s-ciphers %s", side, ciphers)
		line("  ssl-default-%s-ciphersuites %s", side, suites)
	}
	line("")
	line("defaults")
	line("  mode tcp")
	line("  timeout connect %dms", value(lb.Timeouts.ConnectMS, 3000))
	line("  timeout client %dms", value(lb.Timeouts.ClientMS, 30000))
	line("  timeout server %dms", value(lb.Timeouts.ServerMS, 30000))
	line("  timeout check %dms", value(lb.Timeouts.CheckMS, 1000))
	line("  timeout queue %dms", value(lb.Timeouts.ConnectMS, 3000))
	line("  retries 2")
	if !enabled(c) {
		return out.Bytes(), nil
	}
	services, backends := slices.Clone(lb.Services), slices.Clone(lb.Backends)
	sort.Slice(services, func(i, j int) bool { return services[i].ID < services[j].ID })
	sort.Slice(backends, func(i, j int) bool { return backends[i].ID < backends[j].ID })
	serviceByID := map[string]domain.HAProxyService{}
	for _, s := range services {
		serviceByID[s.ID] = s
	}
	for _, s := range services {
		line("")
		line("frontend fe_%s", s.ID)
		line("  mode %s", strings.ToLower(s.Mode))
		bind := fmt.Sprintf("%s:%d", s.ListenAddress, s.Port)
		if s.TLSMode == "TERMINATE" {
			cert := b.Certificates[s.CertificateRef]
			if !safeFile(cert) {
				return nil, errors.New("M5_SECRET_UNAVAILABLE")
			}
			bind += " ssl crt " + cert
			if s.Mode == "HTTP" {
				bind += " alpn h2,http/1.1"
			}
		}
		line("  bind %s", bind)
		if s.ClientTimeoutMS != 0 {
			line("  timeout client %dms", s.ClientTimeoutMS)
		}
		if s.Log {
			line("  log global")
			// No path, query, headers, credentials or packet payload in access logs.
			line("  log-format \"client=%%ci:%%cp frontend=%%ft backend=%%b server=%%s bytes=%%B termination=%%ts\"")
		}
		if s.RedirectHTTPSServiceID != "" {
			target := serviceByID[s.RedirectHTTPSServiceID]
			// Only a syntactically valid DNS hostname or IPv4 is reflected. Strip
			// the original port and set the configured target port; never an URL
			// supplied by Candidate, a second Host header or arbitrary authority.
			line("  acl redirect_host_count req.hdr_cnt(host) eq 1")
			line("  acl redirect_host_valid req.hdr(host) -m reg -i ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$")
			port := ""
			if target.Port != 443 {
				port = fmt.Sprintf(":%d", target.Port)
			}
			line("  http-request redirect prefix https://%%[req.hdr(host),field(1,:)]%s code 308 if redirect_host_count redirect_host_valid", port)
		}
		if s.TLSMode == "PASSTHROUGH" && len(s.Rules) > 0 {
			line("  tcp-request inspect-delay 5s")
			line("  tcp-request content accept if { req.ssl_hello_type 1 }")
		}
		rules := slices.Clone(s.Rules)
		sort.Slice(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
		for _, r := range rules {
			var terms []string
			name := fmt.Sprintf("r%d", r.Priority)
			if r.Host != "" {
				line("  acl %s_host req.hdr(host),field(1,:) -i %s", name, r.Host)
				terms = append(terms, name+"_host")
			}
			if r.SNI != "" {
				fetch := "ssl_fc_sni"
				if s.TLSMode == "PASSTHROUGH" {
					fetch = "req.ssl_sni"
				}
				line("  acl %s_sni %s -i %s", name, fetch, r.SNI)
				terms = append(terms, name+"_sni")
			}
			if r.PathPrefix != "" {
				line("  acl %s_path path -m beg -- %s", name, quote(r.PathPrefix))
				terms = append(terms, name+"_path")
			}
			line("  use_backend be_%s if %s", r.BackendID, strings.Join(terms, " "))
		}
		line("  default_backend be_%s", s.BackendID)
	}
	for _, backend := range backends {
		line("")
		line("backend be_%s", backend.ID)
		line("  mode %s", strings.ToLower(backend.Mode))
		algorithm := map[string]string{"": "roundrobin", "ROUND_ROBIN": "roundrobin", "LEAST_CONNECTIONS": "leastconn", "SOURCE_HASH": "source"}[backend.Algorithm]
		line("  balance %s", algorithm)
		if backend.Algorithm == "SOURCE_HASH" {
			line("  hash-type consistent")
		}
		if backend.ConnectTimeoutMS != 0 {
			line("  timeout connect %dms", backend.ConnectTimeoutMS)
		}
		if backend.ServerTimeoutMS != 0 {
			line("  timeout server %dms", backend.ServerTimeoutMS)
		}
		h := backend.Health
		if h.Kind == "HTTP" {
			uri := h.URI
			if uri == "" {
				uri = "/health"
			}
			host := "localhost"
			if backend.TLS.Enabled {
				host = backend.TLS.ServerName
			}
			line("  option httpchk")
			line("  http-check send meth GET uri %s ver HTTP/1.1 hdr Host %s", quote(uri), host)
			line("  http-check expect status %d", value(h.ExpectedStatus, 200))
		}
		servers := slices.Clone(backend.Servers)
		sort.Slice(servers, func(i, j int) bool { return servers[i].ID < servers[j].ID })
		for _, s := range servers {
			options := fmt.Sprintf("weight %d maxconn %d check inter %dms rise %d fall %d", value(s.Weight, 1), value(s.MaxConnections, 1024), value(h.IntervalMS, 2000), value(h.Rise, 2), value(h.Fall, 3))
			if h.Port != 0 {
				options += fmt.Sprintf(" port %d", h.Port)
			}
			if backend.TLS.Enabled {
				ca := b.CAs[backend.TLS.CARef]
				if !safeFile(ca) {
					return nil, errors.New("M5_SECRET_UNAVAILABLE")
				}
				options += " ssl verify required ca-file " + ca + " verifyhost " + backend.TLS.ServerName + " sni str(" + backend.TLS.ServerName + ") check-sni " + backend.TLS.ServerName
			}
			if s.ProxyProtocol == "V1" {
				options += " send-proxy"
			}
			if s.ProxyProtocol == "V2" {
				options += " send-proxy-v2"
			}
			line("  server srv_%s %s:%d %s", s.ID, s.Address, s.Port, options)
		}
	}
	if out.Len() > 2<<20 {
		return nil, errors.New("M5_OUTPUT_LIMIT: rendered HAProxy configuration")
	}
	return bytes.Clone(out.Bytes()), nil
}
