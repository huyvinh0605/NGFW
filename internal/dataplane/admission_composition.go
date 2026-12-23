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

// AdmissionComposition is an immutable, prepared table, not a deployment
// capability. All scopes share a config generation and table identity. The
// existing schema-1/2 runtime deliberately cannot install this value.
type AdmissionComposition struct {
	base       *AdmissionPlan
	inspection *InspectionAdmissionPlacement
	identity   string
}

// PrepareAdmissionComposition validates the complete configuration before
// partitioning rules by placement. Unknown metrics/algorithms cannot disappear
// during partitioning. OFF retains the legacy no-object behavior.
func PrepareAdmissionComposition(c domain.Config, generation uint64, v ProtectionInventory, r AdmissionReservation, priority int, proof string, caps connectivity.Capabilities) (*AdmissionComposition, error) {
	if _, err := PrepareInspectionAdmissionPlacement(c, generation, v, r, priority, proof, caps); err != nil {
		// OFF has no reservation or objects to preflight.
		if c.Protection != nil && c.Protection.Admission != nil && c.Protection.Admission.Mode != "OFF" {
			return nil, err
		}
	}
	return compileAdmissionComposition(c, generation, r, priority, proof, caps)
}

func compileAdmissionComposition(c domain.Config, generation uint64, r AdmissionReservation, priority int, proof string, caps connectivity.Capabilities) (*AdmissionComposition, error) {
	if errs := configpkg.ValidateProtection(c); len(errs) != 0 {
		return nil, fmt.Errorf("invalid admission configuration: %s", strings.Join(errs, "; "))
	}
	if c.Protection == nil || c.Protection.Admission == nil || c.Protection.Admission.Mode == "OFF" {
		return nil, nil
	}
	projection := c
	projection.Protection = domain.CloneProtectionConfig(c.Protection)
	projection.Protection.Admission.Rules = nil
	for _, rule := range c.Protection.Admission.Rules {
		if rule.Target != "INSPECTION" {
			projection.Protection.Admission.Rules = append(projection.Protection.Admission.Rules, rule)
		}
	}
	var base *AdmissionPlan
	var err error
	if len(projection.Protection.Admission.Rules) > 0 {
		base, err = CompileAdmissionPlan(projection, generation, r)
		if err != nil {
			return nil, err
		}
	}
	inspection, err := compileInspectionAdmissionPlacement(c, generation, r, priority, proof, caps)
	if err != nil {
		return nil, err
	}
	if inspection == nil {
		return nil, errors.New("composition requires an inspection placement; use legacy admission compiler")
	}
	// The full config is already bound by inspection.Identity(). Include the
	// base IR digest explicitly so both compiled outputs are authenticated.
	baseID := ""
	if base != nil {
		baseID = base.Digest
	}
	raw, err := json.Marshal([]string{baseID, inspection.Identity()})
	if err != nil {
		return nil, err
	}
	p := &AdmissionComposition{base: base, inspection: inspection, identity: sha256Hex(raw)}
	if _, err := p.Render(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *AdmissionComposition) Identity() string {
	if p == nil {
		return ""
	}
	return p.identity
}

// Render creates exactly one table with one identity. Each rule has its own
// fixed bucket, even when scopes overlap. This is a table-creation artifact;
// replacement, readback and rollback remain coordinator responsibilities.
func (p *AdmissionComposition) Render() (string, error) {
	if p == nil || p.inspection == nil || !admissionHash.MatchString(p.identity) {
		return "", errors.New("invalid admission composition")
	}
	baseID := ""
	if p.base != nil {
		baseID = p.base.Digest
	}
	raw, err := json.Marshal([]string{baseID, p.inspection.Identity()})
	if err != nil || sha256Hex(raw) != p.identity {
		return "", errors.New("admission composition identity mismatch")
	}
	fragment, err := p.inspection.Render()
	if err != nil {
		return "", err
	}
	seen := map[string]bool{}
	expressions := 28
	groups := [][]AdmissionPlanRule{p.inspection.chains.buckets.Rules}
	if p.base != nil {
		groups = append(groups, p.base.Rules)
	}
	for _, group := range groups {
		for _, rule := range group {
			name := admissionRuleName(rule.Rule.ID)
			if seen[name] {
				return "", errors.New("duplicate composed admission bucket")
			}
			seen[name] = true
			expressions += 7 + max(1, len(rule.Rule.Scope.Services))
			if rule.Rule.AlgorithmID == AdmissionStockAlgorithm {
				expressions += 4
			}
		}
	}
	if len(seen) > configpkg.MaxAdmissionRules || expressions > MaxAdmissionExpressions {
		return "", domain.ErrProtectionCapacity
	}
	var table string
	if p.base != nil {
		// Reuse the legacy renderer byte-for-byte for its hooks, guards and
		// buckets. Replace only the table identity and append regular INS chains.
		table, err = RenderAdmissionTable(*p.base)
		if err != nil {
			return "", err
		}
		table = strings.Replace(table, "chain identity { comment \""+p.base.Digest+"\"; }", "chain identity { comment \""+p.identity+"\"; }", 1)
		if !strings.HasSuffix(table, "}\n") {
			return "", errors.New("invalid admission table framing")
		}
		table = strings.TrimSuffix(table, "}\n") + fragment + "}\n"
	} else {
		table = fmt.Sprintf("table inet %s {\n comment \"%s\"\n chain identity { comment \"%s\"; }\n%s}\n", AdmissionTableName, AdmissionOwnerComment, p.identity, fragment)
	}
	if len(table) > 1<<20 {
		return "", domain.ErrProtectionCapacity
	}
	return table, nil
}
