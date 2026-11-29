package engine

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
)

var routingViews = []string{"summary", "ospf-neighbors", "ospf-interfaces", "bgp-neighbors", "bfd", "routes"}

func routingReadCode(err error) string {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "M5_TIMEOUT"
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		switch code := coded.ErrorCode(); code {
		case ns.ErrUnsupported, ns.ErrRecovery, ns.ErrUnavailable, "M5_OUTPUT_LIMIT", "M5_STATUS_BUSY":
			return code
		}
	}
	return "M5_STATUS_UNAVAILABLE"
}

// CollectRouting is worker-only. It never waits behind an activation or emits
// session/events. HTTP/IPC readers only read the separately published cache.
// A snapshot has one generation and a bounded total across all peer views.
func (c *NetworkServicesCoordinator) CollectRouting(ctx context.Context) (status.Snapshot, error) {
	value, generation := c.deps.Running()
	s := status.Snapshot{Generation: generation, ObservedAt: c.deps.Clock.Now()}
	if generation == 0 {
		return s, domain.ErrNetworkStatusUnavailable
	}
	base := domain.SubsystemStatus{Configured: routingSelected(value), State: "DISABLED"}
	locked := c.mu.TryLock()
	if !locked {
		// Busy is not evidence of a new activation. Keep the previous cached
		// observation and its original timestamp; normal cache expiry will
		// mark prolonged contention stale instead of fabricating STARTING.
		return s, m5Error("STATUS", "M5_STATUS_BUSY", nil)
	}
	defer c.mu.Unlock()
	routingCtx, cancelRouting := context.WithTimeout(ctx, 4*time.Second)
	defer cancelRouting()
	var deliveryResult chan []status.View
	if c.deps.LoadBalancer != nil || c.deps.HAStatus != nil {
		deliveryResult = make(chan []status.View, 1)
		go func() {
			deliveryResult <- c.collectDelivery(ctx, value, generation)
		}()
	}
	if base.Configured {
		base.State, base.ReasonCode = "STARTING", "M5_ACTIVATION_PENDING"
	}
	if locked && (c.recoveryRequired || !c.recovered) {
		base.State, base.ReasonCode = "RECOVERY_REQUIRED", ns.ErrRecovery
	}
	if locked && !c.recoveryRequired && c.routingReadError != "" {
		base.State, base.ReasonCode = "UNKNOWN", c.routingReadError
	}
	var observed domain.RoutingStatus
	canRead := locked && c.recovered && !c.recoveryRequired && c.routingReadError == "" && c.pending == nil && base.Configured
	var readErr error
	var backend interface {
		Status(context.Context, domain.RoutingQuery) (domain.RoutingStatus, error)
	}
	if canRead {
		backend, readErr = c.deps.Routing(routingCtx)
		if readErr == nil {
			observed, readErr = backend.Status(routingCtx, domain.RoutingQuery{View: "summary", Limit: status.MaxItems})
		}
		if readErr == nil {
			if observed.Generation != generation {
				readErr = domain.ErrNetworkStatusUnavailable
			}
			base = observed.Subsystem
			if base.State == "HEALTHY" {
				base.State = "READY"
			}
			// A native observation from an adapter left on another generation
			// must never be relabeled as current Running.
			for _, row := range routingItems(observed) {
				if row.Record().Generation != generation {
					readErr = domain.ErrNetworkStatusUnavailable
					break
				}
			}
		}
		if readErr != nil {
			base = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: routingReadCode(readErr)}
		}
	}
	rows := routingItems(observed)
	for _, name := range routingViews {
		v := status.View{Subsystem: "routing", Name: name, Status: base, Items: []domain.NetworkStatusItem{}}
		if canRead && readErr == nil {
			for _, row := range rows {
				if row.Kind == domain.NetworkStatusViewKind(name) {
					v.Items = append(v.Items, row)
				}
			}
		}
		s.Views = append(s.Views, v)
	}
	count := len(rows)
	capacity := status.MaxItems
	var wanResult chan status.View
	if c.deps.WAN != nil {
		wanReady := canRead && readErr == nil
		if wanReady && value.NetworkServices.WAN != nil && value.NetworkServices.WAN.Enabled {
			capacity -= len(value.NetworkServices.WAN.Paths)
		}
		wanResult = make(chan status.View, 1)
		// A diagnostic TCP timeout must not spend the peer RIB read budget.
		go func() {
			wanResult <- c.collectWAN(ctx, value, generation, base, observed, wanReady, status.MaxItems-len(rows))
		}()
	}
	if value.NetworkServices != nil && value.NetworkServices.Routing != nil && value.NetworkServices.Routing.BGP != nil {
		for _, peer := range value.NetworkServices.Routing.BGP.Neighbors {
			for _, name := range []string{"bgp-accepted", "bgp-advertised", "bgp-received"} {
				v := status.View{Subsystem: "routing", Name: name, PeerID: peer.ID, Status: base, Items: []domain.NetworkStatusItem{}}
				if name == "bgp-received" && !peer.AF.RetainReceivedRoutes {
					v.Status = domain.SubsystemStatus{Configured: base.Configured, State: "UNKNOWN", ReasonCode: ns.ErrUnsupported}
				} else if canRead && readErr == nil {
					part, err := backend.Status(routingCtx, domain.RoutingQuery{View: name, PeerID: peer.ID, Limit: status.MaxItems})
					items := routingItems(part)
					if err == nil && part.Generation != generation {
						err = domain.ErrNetworkStatusUnavailable
					}
					if err == nil && count+len(items) > capacity {
						err = &ns.AdapterError{Code: "M5_OUTPUT_LIMIT"}
					}
					for _, row := range items {
						if row.Record().Generation != generation {
							err = domain.ErrNetworkStatusUnavailable
						}
					}
					if err != nil {
						v.Status = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: routingReadCode(err)}
					} else {
						v.Items = items
						count += len(items)
					}
				}
				s.Views = append(s.Views, v)
			}
		}
	}
	if wanResult != nil {
		wanView := <-wanResult
		count += len(wanView.Items)
		s.Views = append(s.Views, wanView)
	}
	if deliveryResult != nil {
		deliveryViews := <-deliveryResult
		for _, v := range deliveryViews {
			if count+len(v.Items) > status.MaxItems {
				v.Items = []domain.NetworkStatusItem{}
				v.Truncated = true
				v.Status = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: "M5_OUTPUT_LIMIT"}
			}
			count += len(v.Items)
			s.Views = append(s.Views, v)
		}
	}
	// Native rows use collection-start timestamps. Publishing at the end keeps
	// their actual age; the cache independently marks stale rows after 10s.
	s.ObservedAt = c.deps.Clock.Now()
	current, currentGeneration := c.deps.Running()
	if currentGeneration != generation || configDigest(current) != configDigest(value) {
		return s, domain.ErrNetworkStatusUnavailable
	}
	return s, nil
}

func (c *NetworkServicesCoordinator) collectWAN(ctx context.Context, value domain.Config, generation uint64, routingState domain.SubsystemStatus, routes domain.RoutingStatus, canRead bool, remaining int) status.View {
	v := status.View{Subsystem: "wan", Name: "paths", Status: domain.SubsystemStatus{State: "DISABLED"}, Items: []domain.NetworkStatusItem{}}
	var wanted *domain.WANMultiLinkConfig
	if domain.UsesNetworkServices(value) {
		wanted = value.NetworkServices.WAN
	}
	configured := wanted != nil && wanted.Enabled
	if c.wanGeneration != generation && (configured || c.wanGeneration != 0) && (canRead || !configured) {
		if err := c.deps.WAN.Configure(value, ns.Generation(generation)); err != nil {
			v.Status = domain.SubsystemStatus{Configured: configured, State: "UNKNOWN", ReasonCode: routingReadCode(err)}
			return v
		}
		c.wanGeneration = generation
	}
	if !configured {
		return v
	}
	if !canRead {
		v.Status = domain.SubsystemStatus{Configured: true, State: routingState.State, ReasonCode: routingState.ReasonCode}
		return v
	}
	if len(wanted.Paths) > remaining {
		v.Truncated = true
		v.Status = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: "M5_OUTPUT_LIMIT"}
		return v
	}
	observed, err := c.deps.WAN.ObserveWithRouting(ctx, *wanted, routes)
	if err != nil {
		v.Status = domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: routingReadCode(err)}
		return v
	}
	v.Status = observed.Subsystem
	if v.Status.State == "HEALTHY" {
		v.Status.State = "READY"
	}
	for i := range observed.Paths {
		v.Items = append(v.Items, domain.NetworkStatusItem{Kind: "wan_path", WANPath: &observed.Paths[i]})
	}
	return v
}

func routingItems(s domain.RoutingStatus) []domain.NetworkStatusItem {
	out := make([]domain.NetworkStatusItem, 0, len(s.OSPFNeighbors)+len(s.Interfaces)+len(s.BGPNeighbors)+len(s.BFD)+len(s.Routes))
	for i := range s.OSPFNeighbors {
		out = append(out, domain.NetworkStatusItem{Kind: "ospf_neighbor", OSPFNeighbor: &s.OSPFNeighbors[i]})
	}
	for i := range s.Interfaces {
		out = append(out, domain.NetworkStatusItem{Kind: "ospf_interface", OSPFInterface: &s.Interfaces[i]})
	}
	for i := range s.BGPNeighbors {
		out = append(out, domain.NetworkStatusItem{Kind: "bgp_neighbor", BGPNeighbor: &s.BGPNeighbors[i]})
	}
	for i := range s.BFD {
		out = append(out, domain.NetworkStatusItem{Kind: "bfd_peer", BFDPeer: &s.BFD[i]})
	}
	for i := range s.Routes {
		out = append(out, domain.NetworkStatusItem{Kind: "route", Route: &s.Routes[i]})
	}
	return out
}

// RunRoutingStatus is one bounded collector; callers cancel/join it at shutdown.
// Daemon health is in-place state, never an unbounded history of notifications.
func (c *NetworkServicesCoordinator) RunRoutingStatus(ctx context.Context, cache *status.Cache) {
	if c.deps.WAN != nil {
		defer c.deps.WAN.Close()
	}
	collect := func() {
		readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if s, err := c.CollectRouting(readCtx); err == nil {
			_ = cache.Publish(s)
		}
	}
	collect()
	interval := 5 * time.Second
	if c.deps.HAStatus != nil {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			collect()
		}
	}
}

// MaintainNetwork serializes the existing M1 repair worker with the entire
// routing transaction, including the reservation window between native calls.
func (c *NetworkServicesCoordinator) MaintainNetwork(ctx context.Context, maintain func(context.Context) (bool, error)) (bool, error) {
	if !c.mu.TryLock() {
		return false, nil
	}
	defer c.mu.Unlock()
	if c.pending != nil || c.recoveryRequired || !c.recovered {
		return false, nil
	}
	return maintain(ctx)
}
