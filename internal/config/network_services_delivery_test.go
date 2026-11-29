package config

import (
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func deliveryFixture() domain.Config {
	c := routingFixture()
	c.NetworkServices.LoadBalancer = &domain.HAProxyConfig{Enabled: true, Services: []domain.HAProxyService{{ID: "web", ListenAddress: "192.0.2.2", Port: 8088, Mode: "HTTP", BackendID: "origin", Access: domain.ServiceAccess{SourceZones: []string{"wan"}, SourceCIDRs: []string{"0.0.0.0/0"}, InspectionMode: "DELIVERY_ONLY"}}}, Backends: []domain.HAProxyBackend{{ID: "origin", Mode: "HTTP", Servers: []domain.HAProxyServer{{ID: "server", Address: "10.10.0.10", Port: 8080}}, Health: domain.LBHealthCheck{Kind: "HTTP"}}}}
	c.NetworkServices.HA = &domain.VRRPConfig{Enabled: true, Groups: []domain.VRRPGroup{{ID: "gateway", InterfaceID: "peer", VRID: 11, LocalAddress: "192.0.2.2", Addresses: []string{"192.0.2.254/24"}, Peers: []string{"192.0.2.3"}}}}
	// routingFixture names this interface wan0.
	c.NetworkServices.HA.Groups[0].InterfaceID = "wan0"
	return c
}
func TestDeliveryAndVIPValidationDoesNotWeakenBoundaries(t *testing.T) {
	if issues := ValidateNetworkServices(deliveryFixture()); len(issues) != 0 {
		t.Fatalf("valid delivery intent rejected: %#v", issues)
	}
	for _, tt := range []struct {
		name   string
		mutate func(*domain.Config)
	}{
		{"wildcard", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].ListenAddress = "0.0.0.0" }},
		{"management-listener", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].ListenAddress = "192.168.100.1" }},
		{"listener-vip", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].ListenAddress = "192.0.2.254" }},
		{"implicit-admission", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Services[0].Access.SourceCIDRs = nil }},
		{"self-recursion", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Backends[0].Servers[0].Address = "192.0.2.2" }},
		{"management-backend", func(c *domain.Config) {
			c.NetworkServices.LoadBalancer.Backends[0].Servers[0].Address = "192.168.100.10"
		}},
		{"unverified-tls", func(c *domain.Config) { c.NetworkServices.LoadBalancer.Backends[0].TLS.Enabled = true }},
		{"vrrp-local-peer", func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Peers = []string{"192.0.2.2"} }},
		{"vrrp-offlink", func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Addresses = []string{"203.0.113.254/24"} }},
		{"vrrp-owner-priority", func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Priority = 255 }},
		{"vrrp-delay-without-preempt", func(c *domain.Config) { c.NetworkServices.HA.Groups[0].PreemptDelaySeconds = 5 }},
		{"vrrp-duplicate-peers", func(c *domain.Config) { c.NetworkServices.HA.Groups[0].Peers = []string{"192.0.2.3", "192.0.2.3"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := deliveryFixture()
			tt.mutate(&c)
			if issues := ValidateNetworkServices(c); len(issues) == 0 {
				t.Fatal("unsafe intent accepted")
			}
		})
	}
}
