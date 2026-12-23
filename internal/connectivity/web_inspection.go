package connectivity

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"strings"
)

type WebPolicyBinding struct{ ProfileID, ProfileDigest string }
type WebPlan struct {
	Generation uint64
	Backend    domain.WebBackend
	BundleID   string
	Policies   map[string]WebPolicyBinding
}

// Annotates the already-compiled policy program. It never evaluates a tuple or
// changes the order of rules, including earlier ungated ALLOW/DROP rules.
func CompileWebPlan(c domain.Config, p Program, generation uint64) (WebPlan, error) {
	plan := WebPlan{Generation: generation, Backend: domain.EffectiveWebBackend(c), Policies: map[string]WebPolicyBinding{}}
	if !domain.UsesWebInspection(c) {
		return plan, nil
	}
	if generation == 0 || p.Generation != generation {
		return WebPlan{}, fmt.Errorf("web plan generation mismatch")
	}
	if errs := config.ValidateWebInspection(c, domain.WebSchemaCapabilities()); len(errs) != 0 {
		return WebPlan{}, fmt.Errorf("invalid web plan: %s", strings.Join(errs, "; "))
	}
	w := c.RequestGate.WebInspection
	plan.BundleID = w.BundleID
	profiles := map[string]domain.WebProfile{}
	for _, v := range w.Profiles {
		profiles[v.ID] = v
	}
	refs := map[string]string{}
	for _, v := range c.Profiles {
		if v.RequestGate != nil {
			refs[v.ID] = v.RequestGate.WebProfileID
		}
	}
	for id, gate := range p.requestGates {
		ref, ok := profiles[refs[gate.ProfileID]]
		if !ok {
			return WebPlan{}, fmt.Errorf("policy %s has unresolved web profile", id)
		}
		plan.Policies[id] = WebPolicyBinding{ProfileID: ref.ID, ProfileDigest: domain.WebProfileDigest(w.BundleID, ref)}
	}
	return plan, nil
}
