package engine

import (
	"context"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
)

func (c *NetworkServicesCoordinator) collectDelivery(ctx context.Context, cfg domain.Config, generation uint64) []status.View {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var views []status.View
	base := func(configured bool) domain.SubsystemStatus {
		v := domain.SubsystemStatus{State: "DISABLED", Configured: configured}
		if configured {
			v.State = "STARTING"
			if c.recoveryRequired || !c.recovered {
				v.State, v.ReasonCode = "RECOVERY_REQUIRED", "M5_RECOVERY_REQUIRED"
			}
		}
		return v
	}
	ready := c.recovered && !c.recoveryRequired && c.pending == nil
	if c.deps.LoadBalancer != nil {
		configured := loadBalancerSelected(cfg)
		st := base(configured)
		var value domain.LoadBalancerStatus
		if ready && configured {
			backend, err := c.deps.LoadBalancer(ctx)
			if err == nil {
				value, err = backend.Status(ctx)
			}
			st = deliveryStatus(value.Subsystem, err)
		}
		lbViews := []status.View{
			{Subsystem: "load-balancer", Name: "summary", Status: st},
			{Subsystem: "load-balancer", Name: "services", Status: st},
			{Subsystem: "load-balancer", Name: "backends", Status: st},
			{Subsystem: "load-balancer", Name: "servers", Status: st},
		}
		for i := range value.Services {
			lbViews[1].Items = append(lbViews[1].Items, domain.NetworkStatusItem{Kind: "lb_service", LBService: &value.Services[i]})
		}
		for i := range value.Backends {
			lbViews[2].Items = append(lbViews[2].Items, domain.NetworkStatusItem{Kind: "lb_backend", LBBackend: &value.Backends[i]})
		}
		for i := range value.Servers {
			lbViews[3].Items = append(lbViews[3].Items, domain.NetworkStatusItem{Kind: "lb_server", LBServer: &value.Servers[i]})
		}
		views = append(views, lbViews...)
	}
	if c.deps.HA != nil && c.deps.HAStatus != nil {
		configured := haSelected(cfg)
		v := status.View{Subsystem: "ha", Name: "groups", Status: base(configured)}
		if ready && configured {
			value, err := c.deps.HAStatus(ctx)
			v.Status = deliveryStatus(value.Subsystem, err)
			for i := range value.Groups {
				v.Items = append(v.Items, domain.NetworkStatusItem{Kind: "vrrp_group", VRRPGroup: &value.Groups[i]})
			}
		}
		views = append(views, v)
	}
	for i := range views {
		v := &views[i]
		for _, item := range v.Items {
			if item.Record().Generation != generation {
				v.Items = nil
				v.Status = deliveryStatus(domain.SubsystemStatus{}, domain.ErrNetworkStatusUnavailable)
				break
			}
		}
		if v.Items == nil {
			v.Items = []domain.NetworkStatusItem{}
		}
	}
	return views
}

func deliveryStatus(st domain.SubsystemStatus, err error) domain.SubsystemStatus {
	if err != nil || !st.Configured {
		return domain.SubsystemStatus{Configured: true, State: "UNKNOWN", ReasonCode: routingReadCode(err)}
	}
	if st.State == "HEALTHY" {
		st.State = "READY"
	}
	return st
}
