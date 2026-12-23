package dataplane

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

type InspectionRule struct {
	Policy    domain.SecurityPolicy
	Selection connectivity.InspectionSelection
}
type InspectionPlan struct {
	Generation        uint64
	Enabled           bool
	IncludeManagement bool
	Rules             []InspectionRule
	RenderedRules     int
}

func CompileInspectionPlan(c domain.Config, program connectivity.Program) (InspectionPlan, error) {
	plan := InspectionPlan{Generation: program.Generation}
	effective := domain.EffectiveInspectionConfig(c)
	plan.Enabled = effective.Enabled
	plan.IncludeManagement = effective.IncludeManagement
	if !effective.Enabled {
		return plan, nil
	}
	policies := append([]domain.SecurityPolicy(nil), c.Policies...)
	sort.SliceStable(policies, func(i, j int) bool { return policies[i].Priority < policies[j].Priority })
	for _, policy := range policies {
		if !policy.Enabled {
			continue
		}
		selection, ok := program.Selections[policy.ID]
		if !ok {
			selection = connectivity.InspectionSelection{PolicyID: policy.ID, Mode: domain.InspectionModeOff, Generation: program.Generation}
		}
		plan.Rules = append(plan.Rules, InspectionRule{Policy: policy, Selection: selection})
		services := len(policy.Services)
		if services == 0 {
			services = 1
		}
		linesPerDirection := 1
		if selection.Mode == domain.InspectionModeIDS || selection.Mode == domain.InspectionModeIPS {
			linesPerDirection = 2
		}
		plan.RenderedRules += services * 2 * linesPerDirection
		if plan.RenderedRules > 10000 {
			return InspectionPlan{}, fmt.Errorf("inspection rule count exceeds 10000")
		}
	}
	return plan, nil
}

func RenderInspectionRules(plan InspectionPlan, c domain.Config) (string, error) {
	return renderInspectionRules(plan, c, false)
}

// Snapshot schemas 1–3 bind the original nft text, including per-service rules
// and the two separate IDS statements.
func renderInspectionRules(plan InspectionPlan, c domain.Config, legacy bool) (string, error) {
	var builder strings.Builder
	builder.WriteString("flush chain inet ngfw_inspection inspect\n")
	if !plan.Enabled {
		return builder.String(), nil
	}
	zones := buildZoneInterfaces(c)
	managementInterfaces := make([]string, 0)
	if !plan.IncludeManagement {
		for _, iface := range c.Interfaces {
			if iface.Mode == domain.InterfaceManagement && iface.AdminState {
				managementInterfaces = append(managementInterfaces, iface.SystemName)
			}
		}
		sort.Strings(managementInterfaces)
	}
	for _, entry := range plan.Rules {
		for _, reverse := range [...]bool{false, true} {
			lines, err := renderInspectionDirection(entry.Policy, entry.Selection, zones, managementInterfaces, reverse, legacy)
			if err != nil {
				return "", err
			}
			for _, line := range lines {
				builder.WriteString("add rule inet ngfw_inspection inspect " + line + "\n")
			}
		}
	}
	return builder.String(), nil
}

// Keep the predicates shared with Admission's inspection classifier. Verdicts,
// queue/lease handling and historical rendering remain in their own callers.
func inspectionDirectionTerms(policy domain.SecurityPolicy, zones map[string][]string, managementInterfaces []string, reverse, legacy bool) (base, expressions []string, comment string, err error) {
	base = []string{}
	if len(managementInterfaces) > 0 {
		base = append(base, "iifname != "+quoteSet(managementInterfaces), "oifname != "+quoteSet(managementInterfaces))
	}
	sourceZones, destinationZones := policy.SourceZones, policy.DestinationZones
	sourceAddresses, destinationAddresses := policy.SourceAddresses, policy.DestinationAddresses
	if reverse {
		sourceZones, destinationZones = destinationZones, sourceZones
		sourceAddresses, destinationAddresses = destinationAddresses, sourceAddresses
		base = append(base, "ct state established,related")
	}
	if len(sourceZones) > 0 {
		base = append(base, "iifname "+quoteSet(zoneInterfaces(sourceZones, zones)))
	}
	if len(destinationZones) > 0 {
		base = append(base, "oifname "+quoteSet(zoneInterfaces(destinationZones, zones)))
	}
	if len(sourceAddresses) > 0 {
		values, err := canonicalIPv4List(sourceAddresses)
		if err != nil {
			return nil, nil, "", err
		}
		base = append(base, "ip saddr "+valueOrSet(values, false))
	}
	if len(destinationAddresses) > 0 {
		values, err := canonicalIPv4List(destinationAddresses)
		if err != nil {
			return nil, nil, "", err
		}
		base = append(base, "ip daddr "+valueOrSet(values, false))
	}
	if policy.SourcePort != "" {
		if _, e := domain.SourceRange(policy.SourcePort); e != nil {
			return nil, nil, "", e
		}
		key := "th sport "
		if reverse {
			key = "th dport "
		}
		base = append(base, key+policy.SourcePort)
	}
	services := groupInspectionServices
	if legacy {
		services = legacyInspectionServices
	}
	expressions, err = services(policy.Services, reverse)
	if err != nil {
		return nil, nil, "", err
	}
	direction := "original"
	if reverse {
		direction = "reply"
	}
	comment = fmt.Sprintf(`comment "m3:%s:%s"`, policy.ID, direction)
	return base, expressions, comment, nil
}

func renderInspectionDirection(policy domain.SecurityPolicy, selection connectivity.InspectionSelection, zones map[string][]string, managementInterfaces []string, reverse, legacy bool) ([]string, error) {
	base, expressions, comment, err := inspectionDirectionTerms(policy, zones, managementInterfaces, reverse, legacy)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(expressions)*2)
	for _, expression := range expressions {
		parts := append([]string(nil), base...)
		if expression != "" {
			parts = append(parts, expression)
		}
		switch selection.Mode {
		case domain.InspectionModeIDS:
			// An explicit zero snaplen sets NF_LOG_F_COPY_LEN and copies no
			// packet bytes. IDS needs the packet payload for stream/App-ID.
			const logPacket = "log group 100 snaplen 65535 queue-threshold 1"
			if legacy {
				lines = append(lines, strings.Join(append(parts, "counter", logPacket, comment), " "))
				lines = append(lines, strings.Join(append(parts, "counter", "accept", comment), " "))
			} else {
				lines = append(lines, strings.Join(append(parts, "counter", logPacket, "accept", comment), " "))
			}
		case domain.InspectionModeIPS:
			withLease := append(append([]string(nil), parts...), "meta nfproto . meta l4proto @ips_ready", "counter", "queue num 100 bypass", comment)
			lines = append(lines, strings.Join(withLease, " "))
			lines = append(lines, strings.Join(append(parts, "counter", "accept", comment), " "))
		default:
			lines = append(lines, strings.Join(append(parts, "counter", "accept", comment), " "))
		}
	}
	return lines, nil
}

func legacyInspectionServices(services []string, reverse bool) ([]string, error) {
	if len(services) == 0 {
		return []string{""}, nil
	}
	render := serviceExpression
	if reverse {
		render = reverseServiceExpression
	}
	expressions := make([]string, 0, len(services))
	for _, service := range services {
		if service == "" {
			expressions = append(expressions, "")
			continue
		}
		expression, err := render(service)
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, expression)
	}
	return expressions, nil
}

const maxInspectionPortSetRanges = 64

func groupInspectionServices(services []string, reverse bool) ([]string, error) {
	if len(services) == 0 {
		return []string{""}, nil
	}
	protocols := make([]string, 0, 4)
	portsByProtocol := make(map[string][]connectivity.PortRange)
	for _, value := range services {
		service, err := domain.ParseServiceSelector(value)
		if err != nil {
			return nil, err
		}
		ports, exists := portsByProtocol[service.Protocol]
		if !exists {
			protocols = append(protocols, service.Protocol)
		}
		if !service.AllPorts {
			ports = append(ports, connectivity.PortRange{First: service.First, Last: service.Last})
		}
		portsByProtocol[service.Protocol] = ports
	}
	field := " dport "
	if reverse {
		field = " sport "
	}
	expressions := make([]string, 0, len(protocols))
	for _, protocol := range protocols {
		ports := portsByProtocol[protocol]
		if len(ports) == 0 {
			expressions = append(expressions, "meta l4proto "+protocol)
			continue
		}
		ports = mergeInspectionPortRanges(ports)
		for start := 0; start < len(ports); start += maxInspectionPortSetRanges {
			chunk := ports[start:min(start+maxInspectionPortSetRanges, len(ports))]
			expressions = append(expressions, protocol+field+renderInspectionPorts(chunk))
		}
	}
	return expressions, nil
}

func mergeInspectionPortRanges(ports []connectivity.PortRange) []connectivity.PortRange {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].First == ports[j].First {
			return ports[i].Last < ports[j].Last
		}
		return ports[i].First < ports[j].First
	})
	merged := ports[:1]
	for _, port := range ports[1:] {
		current := &merged[len(merged)-1]
		if int(port.First) > int(current.Last)+1 {
			merged = append(merged, port)
		} else if port.Last > current.Last {
			current.Last = port.Last
		}
	}
	return merged
}

func renderInspectionPorts(ports []connectivity.PortRange) string {
	values := make([]string, 0, len(ports))
	for _, port := range ports {
		value := strconv.Itoa(int(port.First))
		if port.Last != port.First {
			value += "-" + strconv.Itoa(int(port.Last))
		}
		values = append(values, value)
	}
	return valueOrSet(values, false)
}
