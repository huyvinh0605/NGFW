package dataplane

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	configpkg "github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestInspectionServiceGroupingKeepsPortCoverage(t *testing.T) {
	services := []string{"udp:53", "tcp:443", "TCP:80", "tcp:8000-8002", "tcp:8002-8004", "tcp:8005", "icmp", "tcp:65535", "tcp:65534", "icmp"}
	for _, test := range []struct {
		reply bool
		field string
	}{{false, "dport"}, {true, "sport"}} {
		got, err := groupInspectionServices(services, test.reply)
		want := []string{"udp " + test.field + " 53", "tcp " + test.field + " { 80, 443, 8000-8005, 65534-65535 }", "meta l4proto icmp"}
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("grouped services: got %v, want %v, error %v", got, want, err)
		}
	}
	if _, err := groupInspectionServices([]string{"tcp:1", ""}, false); err == nil {
		t.Fatal("empty service entry bypassed validation")
	}
	if groups, err := groupInspectionServices(nil, true); err != nil || !slices.Equal(groups, []string{""}) {
		t.Fatalf("empty list did not produce one wildcard: %v, %v", groups, err)
	}
}

func TestInspectionPortSetsBoundDisjointRanges(t *testing.T) {
	for _, count := range []int{63, 64, 65} {
		services := make([]string, count)
		for i := range services {
			services[i] = fmt.Sprintf("tcp:%d", 2*i+1)
		}
		expressions, err := groupInspectionServices(services, false)
		if err != nil || len(expressions) != (count+63)/64 {
			t.Fatalf("%d disjoint ports: %v, %v", count, expressions, err)
		}
		if count == 65 && expressions[1] != "tcp dport 129" {
			t.Fatalf("set split lost its last interval: %v", expressions)
		}
	}
}

func TestInspectionRendererKeepsFirstMatchAndCountsIDSOnce(t *testing.T) {
	c := m3DataplaneConfig()
	c.Profiles[0].Inspection.Mode = domain.InspectionModeIDS
	c.Policies[0].Applications, c.Policies[0].ApplicationMatchMode = nil, ""
	c.Policies[0].Services = []string{"tcp:80", "tcp:443", "tcp:8000-8002", "tcp:8002-8004", "udp:53"}
	off := c.Policies[0]
	off.ID, off.Priority, off.SecurityProfileID = "no-inspect", c.Policies[0].Priority-1, ""
	off.Services = []string{"tcp:443"}
	c.Policies = append(c.Policies, off)
	_, plan, bundle, err := CompileM3(c, 2, M2CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The admission cost remains the original expanded cost, independent of
	// the number of instructions used by the selected compiler.
	if plan.RenderedRules != 22 {
		t.Fatalf("changed admission budget: %d", plan.RenderedRules)
	}
	var rules []string
	for _, line := range strings.Split(bundle.PolicyTransaction, "\n") {
		if strings.HasPrefix(line, "add rule inet ngfw_inspection inspect ") {
			rules = append(rules, line)
		}
	}
	if len(rules) != 6 || !strings.Contains(rules[0], `tcp dport 443 counter accept comment "m3:no-inspect:original"`) ||
		!strings.Contains(rules[1], `tcp sport 443 counter accept comment "m3:no-inspect:reply"`) {
		t.Fatalf("changed OFF precedence or expansion: %v", rules)
	}
	for _, line := range rules[2:] {
		if !strings.Contains(line, "counter log group 100 snaplen 65535 queue-threshold 1 accept") {
			t.Fatalf("IDS did not log and stop after one match: %s", line)
		}
	}
}

func BenchmarkM3InspectionRenderer(b *testing.B) {
	c := m3DataplaneConfig()
	template := c.Policies[0]
	template.Applications, template.ApplicationMatchMode = nil, ""
	template.Services = []string{"tcp:80", "tcp:443", "tcp:8000-8002", "tcp:8002-8004", "udp:53"}
	c.Policies = nil
	c.Profiles[0].Inspection.Mode = domain.InspectionModeIDS
	for i := 0; i < 256; i++ {
		policy := template
		policy.ID, policy.Priority = fmt.Sprintf("policy-%03d", i), i
		policy.DestinationAddresses = []string{fmt.Sprintf("10.99.%d.%d", i/250, i%250+1)}
		c.Policies = append(c.Policies, policy)
	}
	program, err := connectivity.CompileM3(c, 1)
	if err != nil {
		b.Fatal(err)
	}
	plan, err := CompileInspectionPlan(c, program)
	if err != nil {
		b.Fatal(err)
	}
	for _, legacy := range []bool{true, false} {
		name := "v4"
		if legacy {
			name = "v3"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				rendered, err := renderInspectionRules(plan, c, legacy)
				if err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(float64(len(rendered)), "nft-bytes")
			}
		})
	}
}

func m3DataplaneConfig() domain.Config {
	c := configpkg.Defaults()
	c.Zones = []domain.Zone{{ID: "lan"}, {ID: "wan"}}
	c.Interfaces = []domain.Interface{{ID: "lan0", SystemName: "eth1", ZoneID: "lan", Mode: domain.InterfaceL3}, {ID: "wan0", SystemName: "eth0", ZoneID: "wan", Mode: domain.InterfaceL3}}
	c.Inspection = &domain.InspectionConfig{Enabled: true, Limits: domain.DefaultInspectionLimits()}
	c.Profiles = []domain.SecurityProfile{{ID: "ips", IDSIPSEnabled: true, TLSMode: domain.TLSMetadata, Inspection: &domain.InspectionProfile{Mode: domain.InspectionModeIPS, FailMode: "OPEN", RulesetID: configpkg.BuiltinM3RulesetID}}}
	c.Policies = []domain.SecurityPolicy{{ID: "web", Priority: 10, SourceZones: []string{"lan"}, DestinationZones: []string{"wan"}, Services: []string{"tcp:80", "tcp:443"}, Applications: []string{"HTTP", "TLS"}, ApplicationMatchMode: configpkg.ApplicationMatchRestrictL3Allow, SecurityProfileID: "ips", Action: domain.DecisionAllow, Scope: "SESSION", Enabled: true}}
	return c
}

func TestCompileM3BundleKeepsDynamicSetsOutOfPolicyTransaction(t *testing.T) {
	c := m3DataplaneConfig()
	_, plan, bundle, err := CompileM3(c, 2, M2CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rules) != 1 {
		t.Fatalf("unexpected plan %#v", plan)
	}
	if strings.Contains(bundle.PolicyTransaction, "flush table inet ngfw_inspection") || strings.Contains(bundle.PolicyTransaction, "flush set inet ngfw_inspection app_denied_v4") {
		t.Fatal("policy transaction flushes dynamic inspection state")
	}
	for _, want := range []string{"flush chain inet ngfw_inspection inspect", "queue num 100 bypass", "meta nfproto . meta l4proto @ips_ready", "tcp dport 80", "tcp dport 443"} {
		if !strings.Contains(bundle.PolicyTransaction, want) {
			t.Fatalf("missing %q in:\n%s", want, bundle.PolicyTransaction)
		}
	}
}

func TestInspectionSchemaUsesQualifiedExpressionTypes(t *testing.T) {
	script := InspectionSchemaScript()
	if strings.Contains(script, "type integer") {
		t.Fatal("unqualified integer type returned")
	}
	for _, want := range []string{"schema=2", "typeof ct id : verdict", "ct id vmap @app_denied_v4", "flags timeout", "priority -15", "priority 10"} {
		if !strings.Contains(script, want) {
			t.Fatalf("schema missing %q", want)
		}
	}
}

func TestIDSPlanUsesNFLOGNotNFQUEUE(t *testing.T) {
	c := m3DataplaneConfig()
	c.Profiles[0].Inspection.Mode = domain.InspectionModeIDS
	c.Policies[0].Applications = nil
	c.Policies[0].ApplicationMatchMode = ""
	_, _, bundle, err := CompileM3(c, 2, M2CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle.PolicyTransaction, "log group 100") || strings.Contains(bundle.PolicyTransaction, "queue num 100") {
		t.Fatalf("IDS render incorrect:\n%s", bundle.PolicyTransaction)
	}
}

func TestInspectionCompilerExcludesManagementUnlessOptedIn(t *testing.T) {
	c := m3DataplaneConfig()
	c.Interfaces = append(c.Interfaces, domain.Interface{ID: "mgmt0", SystemName: "eth9", ZoneID: "mgmt", Mode: domain.InterfaceManagement, AdminState: true})
	_, _, bundle, err := CompileM3(c, 2, M2CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle.PolicyTransaction, `iifname != "eth9" oifname != "eth9"`) {
		t.Fatalf("management exclusion missing:\n%s", bundle.PolicyTransaction)
	}
	c.Inspection.IncludeManagement = true
	_, _, bundle, err = CompileM3(c, 3, M2CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bundle.PolicyTransaction, `iifname != "eth9"`) {
		t.Fatalf("management exclusion remained after opt-in:\n%s", bundle.PolicyTransaction)
	}
}

func TestInspectionCompilerBoundsExpandedServiceDirections(t *testing.T) {
	c := m3DataplaneConfig()
	c.Policies = make([]domain.SecurityPolicy, 0, 2501)
	for index := 0; index < 2501; index++ {
		c.Policies = append(c.Policies, domain.SecurityPolicy{ID: fmt.Sprintf("p-%d", index), Priority: index + 1, SourceZones: []string{"lan"}, DestinationZones: []string{"wan"}, Services: []string{"tcp:80"}, SecurityProfileID: "ips", Action: domain.DecisionAllow, Scope: "SESSION", Enabled: true})
	}
	program := connectivity.Program{Generation: 1, Selections: map[string]connectivity.InspectionSelection{}}
	for _, policy := range c.Policies {
		program.Selections[policy.ID] = connectivity.InspectionSelection{PolicyID: policy.ID, Mode: domain.InspectionModeIPS, Generation: 1}
	}
	if _, err := CompileInspectionPlan(c, program); err == nil || !strings.Contains(err.Error(), "10000") {
		t.Fatalf("expanded selector cap was not enforced: %v", err)
	}
}
