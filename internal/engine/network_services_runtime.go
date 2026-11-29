package engine

import (
	"context"

	"github.com/kltngfw/ngfw/internal/domain"
)

// NetworkServicesRuntimeReader is installed by engine assembly only. Both
// methods must return cached observations, never probe or initialize adapters.
// It is optional so the legacy service and test doubles need no new methods.
type NetworkServicesRuntimeReader interface {
	NetworkServicesStatus(context.Context, domain.NetworkStatusQuery) (domain.NetworkStatusPage, error)
	NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error)
}

func (s *RuntimeServiceAdapter) NetworkServicesStatus(ctx context.Context, q domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	q, err := domain.NormalizeNetworkStatusQuery(q)
	if err != nil {
		return domain.NetworkStatusPage{}, err
	}
	if err = ctx.Err(); err != nil {
		return domain.NetworkStatusPage{}, err
	}
	if s == nil || s.NetworkServices == nil {
		return domain.NetworkStatusPage{}, domain.ErrNetworkServicesUnsupported
	}
	page, err := s.NetworkServices.NetworkServicesStatus(ctx, q)
	if err == nil && s.routing != nil && page.Generation != s.Config.Version().Version {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	return page, err
}

func (s *RuntimeServiceAdapter) NetworkServicesCapabilities(ctx context.Context) (domain.NetworkServicesCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return domain.NetworkServicesCapabilities{}, err
	}
	if s == nil || s.NetworkServices == nil {
		return domain.NetworkServicesCapabilities{}, domain.ErrNetworkServicesUnsupported
	}
	caps, err := s.NetworkServices.NetworkServicesCapabilities(ctx)
	if err != nil {
		return caps, err
	}
	// Only the explicit, recovered transaction installation grants the longer
	// mutation contract. A cache reader remains read-only by itself.
	if s.routing != nil {
		compiled := s.routing.CompiledCapabilities()
		caps.Supported = compiled.Supported
		caps.Limits = compiled.Limits
		caps.ConfigMutationTimeoutMS = domain.NetworkConfigMutationTimeoutMS
		caps.ProductionReady = false // Whole-appliance acceptance is a separate gate.
	}
	return caps, domain.ValidateNetworkServicesCapabilities(caps)
}
