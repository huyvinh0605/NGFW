package ownership

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type PlannerOptions struct {
	Observer        resources.KernelObserver
	CurrentSnapshot func() (dataplane.ActivationSnapshot, bool)
	Accepted        *state.Journal // Same private accepted.json used by the outer coordinator.
	Pending         *state.Journal // Optional outer WAL; only used for published restoration.
}

// Planner is both the outer ownership dependency and M1's optional mutation
// hook. Construction performs no IO. Enter must receive the durable WAL plan
// before M1 is called; no public "previous verified" boolean grants ownership.
type Planner struct {
	options PlannerOptions
	mu      sync.Mutex
	active  *ns.OwnershipPlan
}

func NewPlanner(o PlannerOptions) (*Planner, error) {
	if o.Observer == nil || o.CurrentSnapshot == nil || o.Accepted == nil || !filepath.IsAbs(o.Accepted.Path) {
		return nil, errors.New("M5_TOOL_UNAVAILABLE: route proof dependencies")
	}
	return &Planner{options: o}, nil
}

var _ ns.OwnershipPlanner = (*Planner)(nil)
var _ dataplane.NetworkOwnership = (*Planner)(nil)

func conflict(message string) error { return errors.New("M5_RESOURCE_CONFLICT: " + message) }
func recovery(message string) error { return errors.New("M5_RECOVERY_REQUIRED: " + message) }

func (p *Planner) Plan(ctx context.Context, old, target domain.Config, g ns.Generation) (ns.OwnershipPlan, error) {
	return p.plan(ctx, old, target, g, false)
}

// PlanPublishedRestore accepts provenance only from an applied, published WAL
// which matches both the exact current snapshot and the intended rollback.
// Ordinary planning continues to require the finalized accepted manifest.
func (p *Planner) PlanPublishedRestore(ctx context.Context, old, target domain.Config, g ns.Generation) (ns.OwnershipPlan, error) {
	return p.plan(ctx, old, target, g, true)
}

func (p *Planner) plan(ctx context.Context, old, target domain.Config, g ns.Generation, published bool) (ns.OwnershipPlan, error) {
	var plan ns.OwnershipPlan
	if e := ctx.Err(); e != nil {
		return plan, e
	}
	if len((config.Validator{}).Validate(target)) != 0 {
		return plan, errors.New("M5_FIELD_INVALID: route ownership target")
	}
	before, ok := p.options.CurrentSnapshot()
	if !ok || before.Generation >= uint64(g) || ns.ConfigDigest(old) != ns.ConfigDigest(before.Config) {
		return plan, recovery("previous applied configuration mismatch")
	}
	if _, e := dataplane.CompileActivationSnapshot(before); e != nil {
		return plan, recovery("previous applied artifact mismatch")
	}
	accepted, exists, e := p.options.Accepted.Load()
	if e != nil {
		return plan, e
	}
	var proof []resources.RouteClaim
	if published {
		if p.options.Pending == nil {
			return plan, recovery("missing published activation WAL")
		}
		r, found, err := p.options.Pending.Load()
		if err != nil {
			return plan, err
		}
		if !found || r.PreviousPublished != nil || (r.Phase != "APPLIED" && r.Phase != "PUBLISHED" && r.Phase != "FINALIZED") ||
			r.TargetGeneration != before.Generation || ns.ConfigDigest(r.TargetConfig) != ns.ConfigDigest(old) ||
			ns.ConfigDigest(r.PreviousConfig) != ns.ConfigDigest(target) || r.TargetDataplane.Schema != before.Schema ||
			r.TargetDataplane.ArtifactHash != before.ArtifactHash || r.TargetDataplane.StaticRulesetHash != before.StaticRulesetHash {
			return plan, recovery("published route proof mismatch")
		}
		proof = r.Ownership.Target
	} else if domain.UsesNetworkServices(old) {
		if !exists || accepted.Phase != "FINALIZED" || accepted.TargetGeneration != before.Generation || ns.ConfigDigest(accepted.TargetConfig) != ns.ConfigDigest(old) {
			return plan, recovery("missing matching accepted route manifest")
		}
		proof = accepted.Ownership.Target
	}
	observed, e := p.options.Observer.Observe(ctx)
	if e != nil {
		return plan, e
	}
	indices := linkIndices(observed)
	previous, e := claimsFor(old, indices, before.Generation)
	if e != nil {
		return plan, e
	}
	wanted, e := claimsFor(target, indices, uint64(g))
	if e != nil {
		return plan, e
	}
	if domain.UsesNetworkServices(old) && !sameClaims(previous, proof) {
		return plan, recovery("accepted claims differ from applied routes")
	}
	for i := range previous {
		c := &previous[i]
		matches := exactRoutes(observed, *c)
		if domain.UsesNetworkServices(old) {
			if len(matches) > 1 || (len(matches) == 1 && (matches[0].Protocol != resources.StaticRouteProtocol || len(matches[0].NextHops) != 0)) {
				return plan, conflict("previous managed route changed provenance")
			}
			continue // A missing previously proven route may be repaired, never a foreign one.
		}
		if len(matches) != 1 || len(matches[0].NextHops) != 0 || (matches[0].Protocol != 3 && matches[0].Protocol != 4) {
			return plan, conflict("legacy route lacks exact applied/kernel proof")
		}
		c.Protocol = matches[0].Protocol // Compensation restores the real original protocol.
	}
	if !domain.UsesNetworkServices(target) {
		for i := range wanted {
			wanted[i].Protocol = 3
		}
	}
	plan = ns.OwnershipPlan{Schema: 1, PreviousGeneration: before.Generation, TargetGeneration: uint64(g), PreviousDigest: ns.ConfigDigest(old), TargetDigest: ns.ConfigDigest(target), PreviousManaged: domain.UsesNetworkServices(old), TargetManaged: domain.UsesNetworkServices(target), Previous: previous, Target: wanted, QuiesceRouting: needsQuiesce(old, target)}
	seen := map[resources.RouteKey]bool{}
	for _, c := range append(slices.Clone(previous), wanted...) {
		if !seen[c.Key] {
			c.Protocol, c.Generation = resources.StaticRouteProtocol, uint64(g)
			plan.Reserved = append(plan.Reserved, c)
			seen[c.Key] = true
		}
	}
	if len(plan.Previous) > 256 || len(plan.Target) > 256 || len(plan.Reserved) > 256 {
		return ns.OwnershipPlan{}, errors.New("M5_FIELD_INVALID: static ownership limit")
	}
	if e = ns.ValidateOwnershipPlan(plan); e != nil {
		return ns.OwnershipPlan{}, e
	}
	// During preparation only an already-owned routing generation may have a
	// dynamic route at a new static prefix. Reserve must withdraw it before M1.
	if e = validateRoutes(observed, plan, true, routingEnabled(old)); e != nil {
		return ns.OwnershipPlan{}, e
	}
	if e = protectLinks(old, target, observed, plan, false); e != nil {
		return ns.OwnershipPlan{}, e
	}
	return plan, nil
}

func (p *Planner) Enter(ctx context.Context, plan ns.OwnershipPlan, _ bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := ns.ValidateOwnershipPlan(plan); e != nil {
		return e
	}
	plan = clonePlan(plan)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active = &plan
	return nil
}

// Complete retires the transaction token after outer verification. A return
// to the legacy path must not keep a hidden ownership observer running.
func (p *Planner) Complete(ctx context.Context, plan ns.OwnershipPlan, restore bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil || !reflect.DeepEqual(*p.active, plan) {
		return recovery("ownership completion mismatch")
	}
	managed := plan.TargetManaged
	if restore {
		managed = plan.PreviousManaged
	}
	if !managed {
		p.active = nil
	}
	return nil
}

func clonePlan(p ns.OwnershipPlan) ns.OwnershipPlan {
	p.Previous, p.Target, p.Reserved = slices.Clone(p.Previous), slices.Clone(p.Target), slices.Clone(p.Reserved)
	return p
}

func (p *Planner) selectedPlan() (ns.OwnershipPlan, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		return ns.OwnershipPlan{}, false
	}
	return clonePlan(*p.active), true
}

func (p *Planner) Verify(ctx context.Context, claims []resources.RouteClaim) error {
	plan, ok := p.selectedPlan()
	if !ok || (!sameClaims(claims, plan.Previous) && !sameClaims(claims, plan.Target)) {
		return recovery("verify requires an entered exact plan")
	}
	s, e := p.options.Observer.Observe(ctx)
	if e != nil {
		return e
	}
	selected := clonePlan(plan)
	selected.Previous, selected.Target = claims, claims
	if e = validateRoutes(s, selected, false, false); e != nil {
		return e
	}
	wanted := map[resources.RouteKey]resources.RouteClaim{}
	for _, c := range claims {
		wanted[c.Key] = c
		r := exactRoutes(s, c)
		if len(r) != 1 || r[0].Protocol != c.Protocol || len(r[0].NextHops) != 0 {
			return conflict("missing/mismatched exact route readback")
		}
	}
	for _, r := range s.Routes {
		for _, c := range plan.Reserved {
			if r.Key == c.Key && ownedRoute(r, plan) {
				if _, ok := wanted[r.Key]; !ok {
					return conflict("retired route remains after transition")
				}
			}
		}
	}
	return nil
}

func exactRoutes(s resources.KernelSnapshot, c resources.RouteClaim) []resources.Route {
	var out []resources.Route
	for _, r := range s.Routes {
		if r.Key == c.Key {
			out = append(out, r)
		}
	}
	return out
}

func sameClaims(a, b []resources.RouteClaim) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[resources.RouteClaim]bool{}
	for _, c := range a {
		if m[c] {
			return false
		}
		m[c] = true
	}
	for _, c := range b {
		if !m[c] {
			return false
		}
		delete(m, c)
	}
	return len(m) == 0
}

func linkIndices(s resources.KernelSnapshot) map[string]int {
	indices := map[string]int{}
	for _, l := range s.Links {
		indices[l.Name] = l.Index
	}
	return indices
}

func claimsFor(c domain.Config, indices map[string]int, generation uint64) ([]resources.RouteClaim, error) {
	interfaces := map[string]domain.Interface{}
	for _, i := range c.Interfaces {
		interfaces[i.ID] = i
	}
	var out []resources.RouteClaim
	for _, r := range c.Routes {
		if !r.Enabled {
			continue
		}
		prefix, e := netip.ParsePrefix(r.DestinationCIDR)
		if e != nil {
			return nil, e
		}
		if !prefix.Addr().Is4() {
			continue
		}
		i, ok := interfaces[r.InterfaceID]
		typ := uint8(1)
		if r.Blackhole {
			typ = 6
		}
		if (!r.Blackhole && (!ok || indices[i.SystemName] <= 0)) || r.ID == "" || r.Metric < 0 || uint64(r.Metric) > uint64(^uint32(0)) {
			return nil, conflict("static route requires an existing explicit interface")
		}
		out = append(out, resources.RouteClaim{Key: resources.RouteKey{Family: 4, Table: 254, Prefix: prefix.Masked().String(), Gateway: r.Gateway, IfIndex: indices[i.SystemName], Metric: uint32(r.Metric), Type: typ}, RouteID: r.ID, Owner: resources.SentinelManaged, Protocol: resources.StaticRouteProtocol, Generation: generation})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RouteID < out[j].RouteID })
	return out, nil
}

func validateRoutes(s resources.KernelSnapshot, p ns.OwnershipPlan, preparing, ownDynamic bool) error {
	allowed := map[resources.RouteKey]map[uint8]bool{}
	oldPrefixes, prefixes := map[string]bool{}, map[string]bool{}
	for _, c := range p.Previous {
		oldPrefixes[c.Key.Prefix] = true
	}
	for _, c := range append(slices.Clone(p.Previous), p.Target...) {
		if allowed[c.Key] == nil {
			allowed[c.Key] = map[uint8]bool{}
		}
		if !preparing {
			allowed[c.Key][c.Protocol] = true
		}
		prefixes[c.Key.Prefix] = true
	}
	if preparing {
		for _, c := range p.Previous {
			allowed[c.Key][c.Protocol] = true
		}
	}
	seen := map[resources.RouteKey]bool{}
	for _, r := range s.Routes {
		// The protocol reservation is global to this IPv4 main-table profile:
		// an unknown proto-200 route is a collision even at a different prefix.
		if r.Key.Family != 4 || r.Key.Table != 254 {
			continue
		}
		if !prefixes[r.Key.Prefix] && r.Protocol != resources.StaticRouteProtocol {
			continue
		}
		if preparing && ownDynamic && !oldPrefixes[r.Key.Prefix] && (r.Protocol == 186 || r.Protocol == 188) {
			continue
		}
		if !allowed[r.Key][r.Protocol] || len(r.NextHops) != 0 || r.Unsupported || seen[r.Key] {
			return conflict("foreign/ambiguous route overlaps ownership")
		}
		seen[r.Key] = true
	}
	return nil
}

func routingEnabled(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.Routing != nil && c.NetworkServices.Routing.Enabled
}

func needsQuiesce(old, target domain.Config) bool {
	if !routingEnabled(old) {
		return false
	}
	if !routingEnabled(target) {
		return true
	}
	next := map[string]domain.Interface{}
	for _, i := range target.Interfaces {
		next[i.ID] = i
	}
	for _, i := range old.Interfaces {
		j, exists := next[i.ID]
		if !exists || i.SystemName != j.SystemName || i.Mode != j.Mode || i.ParentInterfaceID != j.ParentInterfaceID || i.VLANID != j.VLANID || i.MTU != j.MTU || i.AdminState != j.AdminState || !reflect.DeepEqual(i.IPv4Addresses, j.IPv4Addresses) || !reflect.DeepEqual(i.IPv6Addresses, j.IPv6Addresses) {
			return true
		}
	}
	return false
}
