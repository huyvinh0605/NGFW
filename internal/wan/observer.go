package wan

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/wan/health"
)

type RoutingObserver interface {
	Status(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error)
}

type ObserverOptions struct {
	Kernel  resources.KernelObserver
	Routing RoutingObserver
	Clock   ns.Clock
	Probe   func(context.Context, health.ProbeTarget) health.ProbeResult
	// Bound by assembly to the exact lease accepted for this Running generation.
	// A routing daemon reporting Applied alone cannot prove ECMP host settings.
	VerifyECMP func(context.Context, domain.Config, ns.Generation) error
}

type probeCounters struct {
	state, reason       string
	successes, failures uint64
	rise, fall          uint32
	next                int64
	observed            time.Time
	unsupported         bool
}

type observerGeneration struct {
	config     domain.Config
	generation ns.Generation
	ctx        context.Context
	cancel     context.CancelFunc
	probes     map[string]probeCounters
	previous   map[string]domain.WANPathStatus
}

type Observer struct {
	mu     sync.Mutex
	serial chan struct{}
	opts   ObserverOptions
	active *observerGeneration
	closed bool
}

var _ WANBackend = (*Observer)(nil)

func NewObserver(o ObserverOptions) (*Observer, error) {
	if o.Kernel == nil || o.Clock == nil {
		return nil, wanError("CONSTRUCT", ns.ErrValidation)
	}
	if o.Probe == nil {
		o.Probe = health.ProbeTCP
	}
	return &Observer{opts: o, serial: make(chan struct{}, 1)}, nil
}

// Configure installs an immutable Running snapshot; it does not start a worker,
// create traffic, retain events or write kernel state. Cancelling a generation
// interrupts its in-flight probes and prevents late results entering the cache.
func (o *Observer) Configure(c domain.Config, generation ns.Generation) error {
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	var frozen domain.Config
	if e := json.Unmarshal(raw, &frozen); e != nil {
		return e
	}
	if generation == 0 || len(config.ValidateNetworkServices(frozen)) != 0 {
		return wanError("CONFIGURE", ns.ErrValidation)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return wanError("CONFIGURE", ns.ErrUnavailable)
	}
	if o.active != nil {
		if generation < o.active.generation {
			return wanError("CONFIGURE", ns.ErrConflict)
		}
		if generation == o.active.generation {
			if !reflect.DeepEqual(frozen, o.active.config) {
				return wanError("CONFIGURE", ns.ErrConflict)
			}
			return nil
		}
		o.active.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.active = &observerGeneration{config: frozen, generation: generation, ctx: ctx, cancel: cancel, probes: map[string]probeCounters{}, previous: map[string]domain.WANPathStatus{}}
	return nil
}

func (o *Observer) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	if o.active != nil {
		o.active.cancel()
	}
}

func fresh(r domain.NetworkStatusRecord, g ns.Generation, now time.Time) bool {
	age := now.Sub(r.ObservedAt)
	return !r.Stale && r.Generation == uint64(g) && !r.ObservedAt.IsZero() && age >= 0 && age <= 10*time.Second
}

// Observe is intended for the bounded status worker, not one invocation per HTTP
// request. At most four fresh socket probes run concurrently per refresh. All
// workers are joined; no permanent per-path goroutine or event history is kept.
func (o *Observer) Observe(ctx context.Context, wanted domain.WANMultiLinkConfig) (domain.WANStatus, error) {
	if o.opts.Routing == nil {
		return domain.WANStatus{}, wanError("OBSERVE", ns.ErrUnavailable)
	}
	return o.observe(ctx, wanted, func(ctx context.Context, _ ns.Generation) (domain.RoutingStatus, error) {
		return o.opts.Routing.Status(ctx, domain.RoutingQuery{View: "summary"})
	})
}

// ObserveWithRouting reuses the routing collector's generation-bound summary.
func (o *Observer) ObserveWithRouting(ctx context.Context, wanted domain.WANMultiLinkConfig, routing domain.RoutingStatus) (domain.WANStatus, error) {
	return o.observe(ctx, wanted, func(_ context.Context, generation ns.Generation) (domain.RoutingStatus, error) {
		if routing.Generation != uint64(generation) {
			return domain.RoutingStatus{}, wanError("OBSERVE", "M5_STATUS_STALE")
		}
		return routing, nil
	})
}

func (o *Observer) observe(ctx context.Context, wanted domain.WANMultiLinkConfig, readRouting func(context.Context, ns.Generation) (domain.RoutingStatus, error)) (domain.WANStatus, error) {
	empty := domain.WANStatus{Subsystem: domain.SubsystemStatus{State: "DISABLED"}, Paths: []domain.WANPathStatus{}}
	select {
	case o.serial <- struct{}{}:
		defer func() { <-o.serial }()
	case <-ctx.Done():
		return empty, ctx.Err()
	}
	o.mu.Lock()
	a := o.active
	if a == nil || o.closed {
		o.mu.Unlock()
		return empty, wanError("OBSERVE", ns.ErrUnavailable)
	}
	c := a.config
	active := domain.UsesNetworkServices(c) && c.NetworkServices.WAN != nil && c.NetworkServices.WAN.Enabled
	if !active {
		o.mu.Unlock()
		return empty, nil
	}
	if !reflect.DeepEqual(wanted, *c.NetworkServices.WAN) {
		o.mu.Unlock()
		return empty, wanError("OBSERVE", ns.ErrConflict)
	}
	// Use the detached Running intent during callbacks, not caller-owned slices.
	wanted = *c.NetworkServices.WAN
	counts := make(map[string]probeCounters, len(a.probes))
	for id, p := range a.probes {
		counts[id] = p
	}
	o.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if e := a.ctx.Err(); e != nil {
		return empty, e
	}
	now, mono := o.opts.Clock.Now(), o.opts.Clock.BoottimeNS()
	if mono < 0 {
		return empty, wanError("OBSERVE", ns.ErrUnavailable)
	}
	// These sources expose observation only; neither interface grants mutation.
	kernel, ke := o.opts.Kernel.Observe(ctx)
	routes, re := readRouting(ctx, a.generation)
	leaseKnown := wanted.Mode != "FRR_ECMP"
	if !leaseKnown && o.opts.VerifyECMP != nil {
		leaseKnown = o.opts.VerifyECMP(ctx, c, a.generation) == nil
	}
	if len(kernel.Links) > 512 || len(kernel.Routes) > 4096 || len(kernel.Addresses) > 4096 || len(routes.BGPNeighbors) > 128 || len(routes.BFD) > 128 || len(routes.Routes) > 4096 {
		return empty, wanError("OBSERVE", "M5_OUTPUT_LIMIT")
	}
	interfaces, peers := map[string]domain.Interface{}, map[string]domain.BGPNeighbor{}
	for _, i := range c.Interfaces {
		interfaces[i.ID] = i
	}
	for _, n := range c.NetworkServices.Routing.BGP.Neighbors {
		peers[n.ID] = n
	}
	checks := map[string]domain.WANHealthCheck{}
	for _, check := range wanted.HealthChecks {
		checks[check.PathID] = check
	}

	type attempt struct {
		id     string
		target health.ProbeTarget
		result health.ProbeResult
	}
	attempts := make([]attempt, 0, 4)
	for _, path := range wanted.Paths {
		check, hasCheck := checks[path.ID]
		p := counts[path.ID]
		if !hasCheck || p.unsupported || mono < p.next {
			continue
		}
		i, n := interfaces[path.InterfaceID], peers[path.NeighborID]
		if ke != nil || !hasSource(kernel, i.SystemName, n.UpdateSource) {
			counts[path.ID] = unknownProbe(p, "PROBE_BIND_UNAVAILABLE", now)
			continue
		}
		timeout := check.TimeoutMS
		if timeout == 0 {
			timeout = 1000
		}
		attempts = append(attempts, attempt{id: path.ID, target: health.ProbeTarget{Address: netip.MustParseAddr(check.Address), Source: netip.MustParseAddr(n.UpdateSource), Interface: i.SystemName, Port: check.Port, Timeout: time.Duration(timeout) * time.Millisecond}})
	}
	var wg sync.WaitGroup
	for j := range attempts {
		wg.Add(1)
		go func(j int) { defer wg.Done(); attempts[j].result = o.opts.Probe(ctx, attempts[j].target) }(j)
	}
	wg.Wait()
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	if e := a.ctx.Err(); e != nil {
		return empty, e
	}
	finished, finishMono := o.opts.Clock.Now(), o.opts.Clock.BoottimeNS()
	if finishMono < mono || finished.Before(now) {
		return empty, wanError("OBSERVE", "M5_STATUS_STALE")
	}
	for _, attempt := range attempts {
		check := checks[attempt.id]
		p := updateProbe(counts[attempt.id], attempt.result, check, finished)
		interval := check.IntervalMS
		if interval == 0 {
			interval = 3000
		}
		// Stable bounded jitter avoids a shared global RNG or unbounded timers.
		h := fnv.New32a()
		_, _ = h.Write([]byte(attempt.id + finished.String()))
		jitter := int64(h.Sum32()%201) - 100
		p.next = finishMono + int64(time.Duration(interval)*time.Millisecond)*(1000+jitter)/1000
		counts[attempt.id] = p
	}
	out := domain.WANStatus{Mode: wanted.Mode, Paths: make([]domain.WANPathStatus, 0, len(wanted.Paths)), Subsystem: domain.SubsystemStatus{Configured: true, Reachable: ke == nil && re == nil && routes.Subsystem.Reachable, Applied: re == nil && routes.Subsystem.Applied && leaseKnown, State: "UNKNOWN"}}
	selected, fibReason := selectedPrefixes(kernel, wanted, interfaces, peers)
	if ke != nil {
		fibReason = "KERNEL_UNAVAILABLE"
	}
	covered := map[string]bool{}
	degraded, unknown := false, !out.Subsystem.Reachable || !out.Subsystem.Applied
	for _, path := range wanted.Paths {
		i, n := interfaces[path.InterfaceID], peers[path.NeighborID]
		row := domain.WANPathStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: path.ID, Generation: uint64(a.generation), ObservedAt: finished}, InterfaceID: i.ID, NeighborID: n.ID, BGPState: "UNKNOWN", BFDState: "UNKNOWN", ProbeState: "DISABLED", SelectionKnown: fibReason == "", SelectedPrefixes: slices.Clone(selected[path.ID])}
		if row.SelectedPrefixes == nil {
			row.SelectedPrefixes = []string{}
		}
		row.Selected = len(row.SelectedPrefixes) > 0 && row.SelectionKnown
		if fibReason != "" {
			row.Stale, row.Reason = true, fibReason
		}
		bgpMatches, bfdMatches := 0, 0
		for _, neighbor := range routes.BGPNeighbors {
			if re == nil && out.Subsystem.Reachable && neighbor.ID == n.ID && neighbor.InterfaceID == i.ID && neighbor.Address == n.Address && fresh(neighbor.NetworkStatusRecord, a.generation, finished) {
				bgpMatches++
				row.BGPState = neighbor.State
			}
		}
		for _, peer := range routes.BFD {
			if re == nil && out.Subsystem.Reachable && peer.InterfaceID == i.ID && peer.Address == n.Address && peer.LocalAddress == n.UpdateSource && fresh(peer.NetworkStatusRecord, a.generation, finished) {
				bfdMatches++
				row.BFDState = peer.State
			}
		}
		if bgpMatches != 1 {
			row.BGPState = "UNKNOWN"
		}
		if bfdMatches != 1 {
			row.BFDState = "UNKNOWN"
		}
		if row.BGPState == "UNKNOWN" || row.BFDState == "UNKNOWN" {
			row.Stale = true
			if row.Reason == "" {
				row.Reason = "ROUTING_STATUS_STALE"
			}
		}
		if _, checked := checks[path.ID]; checked {
			p := counts[path.ID]
			row.ProbeState, row.ProbeReason = p.state, p.reason
			row.ProbeObservedAt, row.Successes, row.Failures = p.observed, p.successes, p.failures
			row.ConsecutiveSuccesses, row.ConsecutiveFailures = p.rise, p.fall
			if row.ProbeState == "" {
				row.ProbeState, row.ProbeReason = "UNKNOWN", "PROBE_NOT_RUN"
			}
		}
		healthyRouting := row.BGPState == "Established" && row.BFDState == "UP" && !row.Stale
		if row.Selected && healthyRouting {
			for _, prefix := range row.SelectedPrefixes {
				covered[prefix] = true
			}
		}
		degraded = degraded || !healthyRouting || row.ProbeState == "DOWN"
		unknown = unknown || row.Stale || row.ProbeState == "UNKNOWN"
		out.Paths = append(out.Paths, row)
	}
	out.Subsystem.Operational = len(covered) == len(wanted.Prefixes) && !unknown
	switch {
	case unknown:
		out.Subsystem.State, out.Subsystem.ReasonCode = "UNKNOWN", "M5_STATUS_STALE"
		if !leaseKnown {
			out.Subsystem.ReasonCode = "ECMP_LEASE_UNVERIFIED"
		}
	case len(covered) != len(wanted.Prefixes):
		out.Subsystem.State, out.Subsystem.ReasonCode = "DEGRADED", "NO_ACTIVE_PATH"
	case degraded:
		out.Subsystem.State, out.Subsystem.ReasonCode = "DEGRADED", "PATH_OR_PROBE_UNHEALTHY"
	default:
		out.Subsystem.State = "HEALTHY"
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.active != a {
		return empty, wanError("OBSERVE", "M5_STATUS_STALE")
	}
	for j := range out.Paths {
		row := &out.Paths[j]
		old, exists := a.previous[row.ID]
		row.LastTransition = old.LastTransition
		if !exists || old.Selected != row.Selected || old.SelectionKnown != row.SelectionKnown || old.BGPState != row.BGPState || old.BFDState != row.BFDState || old.ProbeState != row.ProbeState || !slices.Equal(old.SelectedPrefixes, row.SelectedPrefixes) {
			row.LastTransition = finished
		}
		copy := *row
		copy.SelectedPrefixes = slices.Clone(row.SelectedPrefixes)
		a.previous[row.ID] = copy
	}
	a.probes = counts
	return out, nil
}

func hasSource(k resources.KernelSnapshot, device, source string) bool {
	index := 0
	for _, link := range k.Links {
		if link.Name == device && slices.Contains(link.Flags, "UP") {
			index = link.Index
		}
	}
	if index == 0 {
		return false
	}
	for _, address := range k.Addresses {
		p, e := netip.ParsePrefix(address.Prefix)
		if e == nil && address.IfIndex == index && p.Addr().String() == source {
			return true
		}
	}
	return false
}

// Selection is taken from the main-table BGP FIB, never from successful probes.
// The per-path list avoids claiming a path handles all monitored prefixes when
// the kernel selected it for only one. Unsupported/foreign winners are explicit.
func selectedPrefixes(k resources.KernelSnapshot, c domain.WANMultiLinkConfig, interfaces map[string]domain.Interface, peers map[string]domain.BGPNeighbor) (map[string][]string, string) {
	out := map[string][]string{}
	byIndex := map[int]string{}
	for _, link := range k.Links {
		byIndex[link.Index] = link.Name
	}
	for _, prefix := range c.Prefixes {
		monitored, _ := netip.ParsePrefix(prefix)
		metric := uint32(math.MaxUint32)
		var winners []resources.Route
		for _, route := range k.Routes {
			if route.Key.Family == 4 && route.Key.Table == 254 {
				p, e := netip.ParsePrefix(route.Key.Prefix)
				if e == nil && p.Bits() > monitored.Bits() && monitored.Contains(p.Addr()) {
					return out, "MORE_SPECIFIC_FIB_ROUTE"
				}
			}
			if route.Key.Family != 4 || route.Key.Table != 254 || route.Key.Prefix != prefix {
				continue
			}
			if route.Key.Metric < metric {
				metric, winners = route.Key.Metric, nil
			}
			if route.Key.Metric == metric {
				winners = append(winners, route)
			}
		}
		if len(winners) > 1 {
			return out, "AMBIGUOUS_FIB_ROUTE"
		}
		for _, route := range winners {
			if route.Protocol != 186 || route.Key.Type != 1 || (route.Unsupported && !route.BGPNextHopResolved) {
				return out, "UNEXPECTED_FIB_ROUTE"
			}
			hops := route.NextHops
			if len(hops) == 0 {
				hops = []resources.NextHop{{Device: byIndex[route.Key.IfIndex], Gateway: route.Key.Gateway, Weight: 1}}
			}
			if c.Mode == "FRR_FAILOVER" && len(hops) != 1 {
				return out, "UNEXPECTED_FIB_NEXTHOP"
			}
			for _, hop := range hops {
				matched := false
				for _, path := range c.Paths {
					if interfaces[path.InterfaceID].SystemName == hop.Device && peers[path.NeighborID].Address == hop.Gateway && hop.Weight == 1 && len(hop.Flags) == 0 && hasSource(k, hop.Device, peers[path.NeighborID].UpdateSource) {
						out[path.ID] = append(out[path.ID], prefix)
						matched = true
					}
				}
				if !matched {
					return out, "UNEXPECTED_FIB_NEXTHOP"
				}
			}
		}
	}
	for id, prefixes := range out {
		sort.Strings(prefixes)
		out[id] = slices.Compact(prefixes)
	}
	return out, ""
}

func unknownProbe(p probeCounters, reason string, now time.Time) probeCounters {
	p.state, p.reason, p.observed = "UNKNOWN", reason, now
	p.rise, p.fall = 0, 0
	p.unsupported = reason == "M5_CAPABILITY_UNSUPPORTED"
	return p
}

func updateProbe(p probeCounters, result health.ProbeResult, check domain.WANHealthCheck, now time.Time) probeCounters {
	rise, fall := uint32(check.Rise), uint32(check.Fall)
	if rise == 0 {
		rise = 2
	}
	if fall == 0 {
		fall = 3
	}
	p.observed, p.reason = now, ""
	if p.state == "" {
		p.state = "UNKNOWN"
	}
	switch result.State {
	case "UP":
		if p.successes < math.MaxUint64 {
			p.successes++
		}
		p.fall = 0
		if p.rise < rise {
			p.rise++
		}
		if p.rise >= rise {
			p.state = "UP"
		}
	case "DOWN":
		if p.failures < math.MaxUint64 {
			p.failures++
		}
		p.rise = 0
		if p.fall < fall {
			p.fall++
		}
		if p.fall >= fall {
			p.state = "DOWN"
		}
		if result.Reason == "PROBE_TIMEOUT" {
			p.reason = "PROBE_TIMEOUT"
		} else {
			p.reason = "PROBE_CONNECT_FAILED"
		}
	default:
		reason := result.Reason
		switch reason {
		case "PROBE_CANCELLED", "PROBE_BIND_UNAVAILABLE", "M5_CAPABILITY_UNSUPPORTED":
		default:
			reason = "PROBE_RESULT_INVALID"
		}
		return unknownProbe(p, reason, now)
	}
	return p
}
