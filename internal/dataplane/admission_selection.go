package dataplane

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// AdmissionInspectionSelector identifies CONFIGURED direct-M3 inspection. It
// is not a post-IPS verdict, a Suricata readiness signal, or an M4 selector.
// The compiler-owned predicates are private and never deserialized from config.
// Until placement and activation have their own proof this selector is not
// called by RenderAdmissionTable and does not enable target INSPECTION.
type AdmissionInspectionSelector struct {
	generation uint64
	exclusions []string
	allowed    []string
	matches    []admissionInspectionMatch
}

type admissionInspectionMatch struct {
	predicate string
	selected  bool
}

var admissionChainName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)

// CompileAdmissionInspectionSelector shares the exact ordered M3 predicate
// compiler, including OFF policies that stop selection and reverse-service
// matching after NAT. The Admission-specific zone/destination/service budgets
// belong to the selected target chain, not to this policy classifier.
func CompileAdmissionInspectionSelector(c domain.Config, generation uint64, reservation AdmissionReservation, caps connectivity.Capabilities) (AdmissionInspectionSelector, error) {
	var out AdmissionInspectionSelector
	if generation == 0 || reservation.validate() != nil || reservation.OwnershipDigest != reservation.ownershipDigest() {
		return out, errors.New("inspection selector requires generation and valid reservation")
	}
	for _, iface := range c.Interfaces {
		if iface.Mode == domain.InterfaceManagement && !slices.Contains(reservation.ExcludedInterfaces, iface.SystemName) {
			return out, errors.New("inspection selector management interface is not excluded")
		}
	}
	program, err := connectivity.CompileForCapabilities(admissionLegacyProjection(c), generation, caps)
	if err != nil {
		return out, err
	}
	plan, err := CompileInspectionPlan(c, program)
	if err != nil {
		return out, err
	}
	out.generation = generation
	out.exclusions = append([]string(nil), reservation.ExcludedInterfaces...)
	out.allowed = append([]string(nil), reservation.AllowedInterfaces...)
	if !plan.Enabled {
		return out, nil
	}
	zones := buildZoneInterfaces(c)
	bytes := 4096 // Reserve fixed guards and chain names within the text budget.
	for _, entry := range plan.Rules {
		for _, reverse := range []bool{false, true} {
			base, expressions, _, err := inspectionDirectionTerms(entry.Policy, zones, nil, reverse, false)
			if err != nil {
				return AdmissionInspectionSelector{}, err
			}
			for _, expression := range expressions {
				parts := append([]string(nil), base...)
				if expression != "" {
					parts = append(parts, expression)
				}
				predicate := strings.Join(parts, " ")
				bytes += len(predicate) + 64
				if bytes > 1<<20 {
					return AdmissionInspectionSelector{}, domain.ErrProtectionCapacity
				}
				out.matches = append(out.matches, admissionInspectionMatch{
					predicate: predicate,
					selected:  entry.Selection.Mode == domain.InspectionModeIDS || entry.Selection.Mode == domain.InspectionModeIPS,
				})
				if len(out.matches) > 10000 {
					return AdmissionInspectionSelector{}, domain.ErrProtectionCapacity
				}
			}
		}
	}
	return out, nil
}

// Render emits a regular chain only. The caller still needs an independently
// reserved base hook and transaction; no ACCEPT, queue, NFLOG, mark or conntrack
// write is emitted here. GOTO preserves first-match selection if the selected
// budget chain returns, rather than falling through to a later policy.
func (s AdmissionInspectionSelector) Render(chain, selectedChain string) (string, error) {
	if s.generation == 0 || !admissionChainName.MatchString(chain) || !admissionChainName.MatchString(selectedChain) || chain == selectedChain {
		return "", errors.New("invalid inspection selector chain identity")
	}
	var b strings.Builder
	fmt.Fprintf(&b, " chain %s {\n", chain)
	b.WriteString("  meta nfproto != ipv4 return\n  ct state { invalid, untracked } return\n")
	fmt.Fprintf(&b, "  iifname != %s return\n  iifname %s return\n  oifname %s return\n", quoteSet(s.allowed), quoteSet(s.exclusions), quoteSet(s.exclusions))
	b.WriteString("  ip protocol { 89, 112 } return\n  ip daddr { 224.0.0.0/4, 255.255.255.255 } return\n")
	b.WriteString("  tcp sport 179 return\n  tcp dport 179 return\n  udp sport { 67, 68, 3784, 3785, 4784 } return\n  udp dport { 67, 68, 3784, 3785, 4784 } return\n")
	b.WriteString("  meta l4proto tcp ct original proto-dst 179 return\n  meta l4proto udp ct original proto-dst { 67, 68, 3784, 3785, 4784 } return\n")
	for _, match := range s.matches {
		verdict := "return"
		if match.selected {
			verdict = "goto " + selectedChain
		}
		parts := []string{}
		if match.predicate != "" {
			parts = append(parts, match.predicate)
		}
		parts = append(parts, verdict)
		fmt.Fprintf(&b, "  %s\n", strings.Join(parts, " "))
	}
	b.WriteString(" }\n")
	if b.Len() > 1<<20 {
		return "", domain.ErrProtectionCapacity
	}
	return b.String(), nil
}
