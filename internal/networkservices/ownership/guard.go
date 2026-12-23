package ownership

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

// PreparePlan re-observes after FRR's reservation/withdrawal barrier. Its only
// output is a detached M1 plan; it never writes a kernel object itself.
func (p *Planner) PreparePlan(ctx context.Context, source, target domain.Config, operations []dataplane.NetworkOperation) ([]dataplane.NetworkOperation, error) {
	plan, entered := p.selectedPlan()
	if !entered {
		if !domain.UsesNetworkServices(source) && !domain.UsesNetworkServices(target) {
			return copyOperations(operations), nil
		}
		return nil, recovery("route ownership transaction not entered")
	}
	wanted, sourceDigest := ns.ConfigDigest(target), ns.ConfigDigest(source)
	if sourceDigest != plan.PreviousDigest && sourceDigest != plan.TargetDigest {
		return nil, recovery("unexpected network source")
	}
	var claims []resources.RouteClaim
	if wanted == plan.TargetDigest {
		claims = plan.Target
	} else if wanted == plan.PreviousDigest {
		claims = plan.Previous
	} else {
		return nil, recovery("unexpected network target")
	}
	observed, e := p.options.Observer.Observe(ctx)
	if e != nil {
		return nil, e
	}
	if e = validateRoutes(observed, plan, false, false); e != nil {
		return nil, e
	}
	if e = protectLinks(source, target, observed, plan, true); e != nil {
		return nil, e
	}
	indices := linkIndices(observed)
	generation := plan.TargetGeneration
	if wanted != plan.TargetDigest {
		generation = plan.PreviousGeneration
	}
	expected, e := claimsFor(target, indices, generation)
	if e != nil {
		return nil, e
	}
	if !sameClaimIntent(expected, claims) {
		return nil, conflict("route interface identity changed since preparation")
	}
	out := copyOperations(operations)
	all := append(slices.Clone(plan.Previous), plan.Target...)
	for i := range out {
		op := &out[i]
		m := op.RouteMutation
		if m == nil {
			if op.Kind == dataplane.OperationCommand && len(op.Args) > 1 && op.Args[1] == "route" {
				return nil, recovery("route operation lacks typed intent")
			}
			continue
		}
		if m.Family == 6 {
			continue
		} // M5 does not take ownership of legacy IPv6 static routes.
		pool := claims
		if m.Action == "del" {
			pool = all
		} else if m.Action != "replace" {
			return nil, recovery("unknown route action")
		}
		c, ok := mutationClaim(*m, indices, pool)
		if !ok {
			return nil, recovery("typed route differs from journaled intent")
		}
		if m.Action == "del" {
			actual := exactRoutes(observed, c)
			if len(actual) == 1 {
				c.Protocol = actual[0].Protocol
			}
		}
		op.Args = routeArgv(*m, c)
		op.RouteClaim = &c
	}
	return out, nil
}

func sameClaimIntent(a, b []resources.RouteClaim) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	for i := range a {
		a[i].Protocol = 0
	}
	for i := range b {
		b[i].Protocol = 0
	}
	return sameClaims(a, b)
}
func mutationClaim(m dataplane.RouteMutation, indices map[string]int, claims []resources.RouteClaim) (resources.RouteClaim, bool) {
	p, e := netip.ParsePrefix(m.Prefix)
	if e != nil || !p.Addr().Is4() || (!m.Blackhole && m.InterfaceName == "") {
		return resources.RouteClaim{}, false
	}
	typ := uint8(1)
	if m.Blackhole {
		typ = 6
	}
	k := resources.RouteKey{Family: 4, Table: 254, Prefix: p.Masked().String(), Gateway: m.Gateway, IfIndex: indices[m.InterfaceName], Metric: m.Metric, Type: typ}
	for _, c := range claims {
		if c.RouteID == m.RouteID && c.Key == k {
			return c, true
		}
	}
	return resources.RouteClaim{}, false
}
func routeArgv(m dataplane.RouteMutation, c resources.RouteClaim) []string {
	a := []string{"-4", "route", m.Action}
	if m.Blackhole {
		a = append(a, "blackhole")
	}
	a = append(a, c.Key.Prefix)
	if c.Key.Gateway != "" {
		a = append(a, "via", c.Key.Gateway)
	}
	if !m.Blackhole {
		a = append(a, "dev", m.InterfaceName)
	}
	return append(a, "metric", strconv.FormatUint(uint64(c.Key.Metric), 10), "table", "254", "proto", fmt.Sprint(c.Protocol))
}
func copyOperations(in []dataplane.NetworkOperation) []dataplane.NetworkOperation {
	out := slices.Clone(in)
	for i := range out {
		out[i].Args = slices.Clone(in[i].Args)
		if in[i].RouteMutation != nil {
			m := *in[i].RouteMutation
			out[i].RouteMutation = &m
		}
		if in[i].RouteClaim != nil {
			c := *in[i].RouteClaim
			out[i].RouteClaim = &c
		}
	}
	return out
}
