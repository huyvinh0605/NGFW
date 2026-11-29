package config

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/domain"
	"net/netip"
	"strings"
)

func ValidateLoadBalancer(c domain.Config) []ValidationIssue {
	v := newNetworkValidator(c)
	if c.NetworkServices == nil || c.NetworkServices.LoadBalancer == nil {
		return nil
	}
	l := c.NetworkServices.LoadBalancer
	p := "network_services.load_balancer"
	if l.MaxConnections > 20000 {
		v.invalid(p+".max_connections", "expected 1..20000 or 0 for 2048")
	}
	if l.TLSMinVersion != "" && l.TLSMinVersion != "TLS12" && l.TLSMinVersion != "TLS13" {
		v.invalid(p+".tls_min_version", "expected TLS12 or TLS13")
	}
	if l.LogLevel != "" && l.LogLevel != "ERROR" && l.LogLevel != "WARNING" && l.LogLevel != "INFO" {
		v.invalid(p+".log_level", "expected ERROR, WARNING or INFO")
	}
	v.timeout(p+".timeouts.connect_ms", l.Timeouts.ConnectMS, 100, 60000)
	v.timeout(p+".timeouts.client_ms", l.Timeouts.ClientMS, 1000, 3600000)
	v.timeout(p+".timeouts.server_ms", l.Timeouts.ServerMS, 1000, 3600000)
	v.timeout(p+".timeouts.check_ms", l.Timeouts.CheckMS, 100, 10000)
	min := 0
	if l.Enabled {
		min = 1
	}
	v.count(p+".services", len(l.Services), min, 32)
	v.count(p+".backends", len(l.Backends), min, 64)
	backends := map[string]domain.HAProxyBackend{}
	for _, b := range l.Backends {
		backends[b.ID] = b
	}
	services := map[string]domain.HAProxyService{}
	for _, s := range l.Services {
		services[s.ID] = s
	}
	serviceIDs, bindings := map[string]bool{}, map[string]bool{}
	for j, s := range l.Services {
		q := fmt.Sprintf("%s.services[%d]", p, j)
		v.id(q+".id", s.ID, serviceIDs)
		a := v.address(q+".listen_address", s.ListenAddress)
		found := false
		for _, i := range c.Interfaces {
			if owns(i, a) && i.AdminState && !v.management[i.ZoneID] && i.Mode != domain.InterfaceVLANParent {
				found = true
			}
		}
		if !found {
			v.invalid(q+".listen_address", "listener must bind an ordinary configured non-MGMT IPv4 address")
		}
		if s.Port == 0 {
			v.invalid(q+".port", "expected 1..65535")
		}
		if s.Mode != "TCP" && s.Mode != "HTTP" {
			v.invalid(q+".mode", "expected TCP or HTTP")
		}
		key := fmt.Sprintf("%s:%d", a, s.Port)
		if bindings[key] {
			v.conflict(q, "duplicate listener tuple")
		}
		bindings[key] = true
		if s.TLSMode != "" && s.TLSMode != "NONE" && s.TLSMode != "TERMINATE" && s.TLSMode != "PASSTHROUGH" {
			v.invalid(q+".tls_mode", "expected NONE, TERMINATE or PASSTHROUGH")
		}
		if s.TLSMode == "PASSTHROUGH" && s.Mode != "TCP" {
			v.invalid(q+".tls_mode", "TLS passthrough requires TCP mode")
		}
		if s.TLSMode == "TERMINATE" {
			if !secretID.MatchString(s.CertificateRef) {
				v.invalid(q+".certificate_ref", "TLS termination requires an opaque certificate name@version")
			}
		} else if s.CertificateRef != "" {
			v.invalid(q+".certificate_ref", "certificate is only valid for TLS termination")
		}
		if b, ok := backends[s.BackendID]; !ok {
			v.ref(q+".backend_id", "unknown default backend")
		} else if b.Mode != s.Mode {
			v.invalid(q+".backend_id", "backend mode must match service mode")
		}
		v.count(q+".access.source_zones", len(s.Access.SourceZones), 1, len(c.Zones))
		zones := map[string]bool{}
		for _, z := range s.Access.SourceZones {
			if !v.zones[z] {
				v.ref(q+".access.source_zones", "unknown source zone")
			}
			if zones[z] {
				v.invalid(q+".access.source_zones", "duplicate zone")
			}
			zones[z] = true
		}
		v.count(q+".access.source_cidrs", len(s.Access.SourceCIDRs), 1, 32)
		cidrs := map[string]bool{}
		for _, s := range s.Access.SourceCIDRs {
			v.prefix(q+".access.source_cidrs", s)
			if cidrs[s] {
				v.invalid(q+".access.source_cidrs", "duplicate CIDR")
			}
			cidrs[s] = true
		}
		if s.Access.InspectionMode != "DELIVERY_ONLY" {
			v.invalid(q+".access.inspection_mode", "core HAProxy services require DELIVERY_ONLY")
		}
		v.count(q+".rules", len(s.Rules), 0, 64)
		priorities := map[uint16]bool{}
		for k, r := range s.Rules {
			a := fmt.Sprintf("%s.rules[%d]", q, k)
			if r.Priority == 0 || priorities[r.Priority] {
				v.invalid(a+".priority", "expected unique priority 1..65535")
			}
			priorities[r.Priority] = true
			if r.Host == "" && r.SNI == "" && r.PathPrefix == "" {
				v.invalid(a, "route requires a Host, SNI or path selector")
			}
			if r.Host != "" && (!validDNS(r.Host) || s.Mode != "HTTP") {
				v.invalid(a+".host", "exact canonical DNS host requires HTTP mode")
			}
			if r.SNI != "" && (!validDNS(r.SNI) || s.TLSMode == "NONE" || s.TLSMode == "") {
				v.invalid(a+".sni", "exact canonical SNI requires a TLS service")
			}
			if r.PathPrefix != "" && (!safePath(r.PathPrefix) || s.Mode != "HTTP") {
				v.invalid(a+".path_prefix", "bounded absolute path selector requires HTTP mode")
			}
			if b, ok := backends[r.BackendID]; !ok {
				v.ref(a+".backend_id", "unknown rule backend")
			} else if b.Mode != s.Mode {
				v.invalid(a+".backend_id", "backend mode must match service mode")
			}
		}
		if s.RedirectHTTPSServiceID != "" {
			target, ok := services[s.RedirectHTTPSServiceID]
			if !ok {
				v.ref(q+".redirect_https_service_id", "unknown redirect target")
			} else if s.ID == target.ID || s.Mode != "HTTP" || (s.TLSMode != "" && s.TLSMode != "NONE") || target.Mode != "HTTP" || target.TLSMode != "TERMINATE" || target.ListenAddress != s.ListenAddress || target.RedirectHTTPSServiceID != "" {
				v.invalid(q+".redirect_https_service_id", "redirect requires a plain HTTP service and a terminating HTTP target on the same address without a redirect loop")
			}
		}
		v.timeout(q+".client_timeout_ms", s.ClientTimeoutMS, 1000, 3600000)
		if c.NetworkServices.Enabled && l.Enabled {
			if s.Port == 8080 || s.Port == 5173 {
				v.conflict(q+".port", "reserved management listener port")
			}
			for _, n := range c.NATRules {
				if !n.Enabled || !strings.EqualFold(n.Type, "DNAT") || (n.Protocol != "" && !strings.EqualFold(n.Protocol, "tcp")) || (n.OriginalPort != 0 && n.OriginalPort != int(s.Port)) {
					continue
				}
				prefix, e := netip.ParsePrefix(n.DestinationNetwork)
				if n.DestinationNetwork == "" || (e == nil && prefix.Contains(a)) {
					v.conflict(q, "listener overlaps an enabled DNAT tuple")
				}
			}
		}
	}
	ids := map[string]bool{}
	for j, b := range l.Backends {
		q := fmt.Sprintf("%s.backends[%d]", p, j)
		v.id(q+".id", b.ID, ids)
		if b.Mode != "TCP" && b.Mode != "HTTP" {
			v.invalid(q+".mode", "expected TCP or HTTP")
		}
		if b.Algorithm != "" && b.Algorithm != "ROUND_ROBIN" && b.Algorithm != "LEAST_CONNECTIONS" && b.Algorithm != "SOURCE_HASH" {
			v.invalid(q+".algorithm", "unsupported load balancing algorithm")
		}
		v.count(q+".servers", len(b.Servers), 1, 32)
		servers, endpoints := map[string]bool{}, map[string]bool{}
		for k, s := range b.Servers {
			a := fmt.Sprintf("%s.servers[%d]", q, k)
			v.id(a+".id", s.ID, servers)
			ip := v.address(a+".address", s.Address)
			if v.local[ip] {
				v.conflict(a+".address", "local backend would permit self-recursion or management access")
			}
			for _, i := range c.Interfaces {
				if v.management[i.ZoneID] {
					for _, s := range i.IPv4Addresses {
						if prefix, e := netip.ParsePrefix(s); e == nil && prefix.Contains(ip) {
							v.conflict(a+".address", "backend cannot be on a management network")
						}
					}
				}
			}
			if s.Port == 0 {
				v.invalid(a+".port", "expected 1..65535")
			}
			key := fmt.Sprintf("%s:%d", ip, s.Port)
			if endpoints[key] {
				v.invalid(a, "duplicate backend endpoint")
			}
			endpoints[key] = true
			if s.Weight > 256 || s.MaxConnections > 20000 {
				v.invalid(a, "server weight or connection limit exceeds bounds")
			}
			if s.ProxyProtocol != "" && s.ProxyProtocol != "OFF" && s.ProxyProtocol != "V1" && s.ProxyProtocol != "V2" {
				v.invalid(a+".proxy_protocol", "expected OFF, V1 or V2")
			}
		}
		h := b.Health
		if h.Kind != "" && h.Kind != "TCP" && h.Kind != "HTTP" {
			v.invalid(q+".health.kind", "expected TCP or HTTP")
		}
		if h.Kind == "HTTP" {
			if b.Mode != "HTTP" {
				v.invalid(q+".health.kind", "HTTP health requires an HTTP backend")
			}
			if h.URI != "" && !safePath(h.URI) {
				v.invalid(q+".health.uri", "invalid absolute health path")
			}
			if h.ExpectedStatus != 0 && (h.ExpectedStatus < 100 || h.ExpectedStatus > 599) {
				v.invalid(q+".health.expected_status", "expected 100..599")
			}
		} else if h.URI != "" || h.ExpectedStatus != 0 {
			v.invalid(q+".health", "TCP health cannot use HTTP fields")
		}
		check := l.Timeouts.CheckMS
		if check == 0 {
			check = 1000
		}
		interval := h.IntervalMS
		if interval == 0 {
			interval = 2000
		}
		if interval < 500 || interval > 60000 || interval <= check {
			v.invalid(q+".health.interval_ms", "expected 500..60000 and greater than check timeout")
		}
		if h.Rise > 10 || h.Fall > 10 {
			v.invalid(q+".health", "rise/fall must be 1..10 or 0 for defaults")
		}
		if b.TLS.Enabled {
			if !secretID.MatchString(b.TLS.CARef) || !validDNS(b.TLS.ServerName) {
				v.invalid(q+".tls", "verified backend TLS requires a CA name@version and canonical DNS server name")
			}
		} else if b.TLS.CARef != "" || b.TLS.ServerName != "" {
			v.invalid(q+".tls", "disabled TLS cannot carry TLS fields")
		}
		v.timeout(q+".connect_timeout_ms", b.ConnectTimeoutMS, 100, 60000)
		v.timeout(q+".server_timeout_ms", b.ServerTimeoutMS, 1000, 3600000)
	}
	return v.issues
}

func (v *networkValidator) timeout(p string, n, min, max uint32) {
	if n != 0 && (n < min || n > max) {
		v.invalid(p, fmt.Sprintf("expected %d..%d milliseconds or 0 for default", min, max))
	}
}
