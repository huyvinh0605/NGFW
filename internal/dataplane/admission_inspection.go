package dataplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	configpkg "github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

const AdmissionInspectionAlgorithm = "nft-ipv4-inspection-token-bucket-v1"

// InspectionAdmissionChains is compiler-owned and deliberately not a persisted
// activation schema. The selector and fixed buckets share one generation and
// configuration identity. Hook reservation/activation remain separate gates.
type InspectionAdmissionChains struct {
	selector AdmissionInspectionSelector
	buckets  AdmissionPlan
	identity string
}

// CompileInspectionAdmissionChains composes selected direct-M3 traffic with
// per-rule packet/L3-byte budgets. Other Admission rules remain owned by their
// existing compiler; this helper never changes Candidate/Running or capability.
func CompileInspectionAdmissionChains(c domain.Config, generation uint64, r AdmissionReservation, caps connectivity.Capabilities) (*InspectionAdmissionChains, error) {
	if errs := configpkg.ValidateProtection(c); len(errs) != 0 {
		return nil, fmt.Errorf("invalid protection configuration: %s", strings.Join(errs, "; "))
	}
	if c.Protection == nil || c.Protection.Admission == nil || c.Protection.Admission.Mode == "OFF" {
		return nil, nil
	}
	projection := c
	projection.Protection = domain.CloneProtectionConfig(c.Protection)
	projection.Protection.Admission.Rules = nil
	for _, rule := range c.Protection.Admission.Rules {
		if rule.Target != "INSPECTION" {
			continue
		}
		if rule.AlgorithmID != AdmissionInspectionAlgorithm {
			return nil, domain.ErrProtectionUnsupported
		}
		// Private compiler projection reuses the validated tracked packet/byte
		// arithmetic, pre-DNAT services, ingress mapping and failure semantics.
		// It is never published as config, stats, or an installed AdmissionPlan.
		rule.Target, rule.AlgorithmID = "NGFW", AdmissionTrackedAlgorithm
		projection.Protection.Admission.Rules = append(projection.Protection.Admission.Rules, rule)
	}
	if len(projection.Protection.Admission.Rules) == 0 {
		return nil, nil
	}
	buckets, err := CompileAdmissionPlan(projection, generation, r)
	if err != nil {
		return nil, err
	}
	selector, err := CompileAdmissionInspectionSelector(c, generation, r, caps)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Config      domain.Config
		Generation  uint64
		Reservation AdmissionReservation
	}{c, generation, r})
	if err != nil {
		return nil, err
	}
	result := &InspectionAdmissionChains{selector: selector, buckets: *buckets, identity: sha256Hex(raw)}
	if _, err = result.Render(); err != nil {
		return nil, err
	}
	return result, nil
}

// Identity binds the original config, not the private bucket projection. It
// must not be used as an activation receipt or evidence of installed rules.
func (p *InspectionAdmissionChains) Identity() string {
	if p == nil {
		return ""
	}
	return p.identity
}

// Render returns regular chains/counters for composition in an owned table.
// No hook is chosen or installed. A future base chain must enter ins_selector,
// never ins_budget directly, after M1/M2 policy and before M3 inspection.
func (p *InspectionAdmissionChains) Render() (string, error) {
	if p == nil || !admissionHash.MatchString(p.identity) || p.buckets.Generation == 0 || p.selector.generation != p.buckets.Generation || p.buckets.Digest != p.buckets.digest() {
		return "", errors.New("invalid inspection admission compiler identity")
	}
	selector, err := p.selector.Render("ins_selector", "ins_budget")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err = renderAdmissionBuckets(&b, p.buckets); err != nil {
		return "", err
	}
	b.WriteString(" chain ins_budget {\n")
	for _, pr := range p.buckets.Rules {
		fmt.Fprintf(&b, "  iifname %s ", quoteSet(pr.Interfaces))
		if pr.Rule.Scope.Direction != "BOTH" {
			fmt.Fprintf(&b, "ct direction %s ", strings.ToLower(pr.Rule.Scope.Direction))
		}
		if len(pr.Rule.Scope.DestinationCIDRs) > 0 {
			fmt.Fprintf(&b, "ct original ip daddr %s ", valueOrSet(pr.Rule.Scope.DestinationCIDRs, false))
		}
		fmt.Fprintf(&b, "jump %s_scope\n", admissionRuleName(pr.Rule.ID))
	}
	b.WriteString(" }\n")
	b.WriteString(selector)
	if b.Len() > 1<<20 {
		return "", domain.ErrProtectionCapacity
	}
	return b.String(), nil
}
