package engine

import (
	"context"
	"errors"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// InstallRoutingCoordinator is the explicit activation seam. A cache reader or
// positive capability document cannot grant mutation authority. Assembly must
// supply all native dependencies and recover the WAL before installing it.
// Call once before exposing the service to IPC; it performs no native IO.
func (s *RuntimeServiceAdapter) InstallRoutingCoordinator(c *NetworkServicesCoordinator) error {
	if s == nil || s.Config == nil || s.routing != nil || c == nil {
		return domain.ErrNetworkServicesUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.recovered || c.recoveryRequired || c.pending != nil {
		return errors.New("M5_RECOVERY_REQUIRED: routing assembly is not recovered")
	}
	value, generation := c.deps.Running()
	if generation != s.Config.Version().Version || configDigest(value) != configDigest(s.Config.Running()) {
		return errors.New("M5_RECOVERY_REQUIRED: routing manager identity differs")
	}
	s.routing = c
	return nil
}

func (s *RuntimeServiceAdapter) validateRoutingActivation(value domain.Config) error {
	old := s.Config.Running()
	if value.NetworkServices == nil && old.NetworkServices == nil {
		return nil
	}
	if s.routing == nil || !s.routing.SupportsConfig(value) || !s.routing.SupportsConfig(old) {
		return domain.ErrNetworkServicesUnsupported
	}
	return nil
}

func (s *RuntimeServiceAdapter) prepareConfig(ctx context.Context, value domain.Config, generation uint64, restoring bool) error {
	if s.BeforeActivate != nil {
		if err := s.BeforeActivate(ctx, value, generation); err != nil {
			return err
		}
	}
	if s.webActivation != nil {
		handled := false
		var err error
		if restoring {
			handled, err = s.webActivation.prepareRollback(ctx, value, generation)
		}
		if err == nil && !handled {
			err = s.webActivation.Prepare(ctx, value, generation)
		}
		if err != nil {
			return err
		}
	}
	if s.routing != nil {
		if restoring {
			return s.routing.PrepareRestoration(ctx, value, generation)
		}
		return s.routing.Prepare(ctx, value, generation)
	}
	return nil
}

func (s *RuntimeServiceAdapter) compileProgram(value domain.Config, generation uint64) (connectivity.Program, error) {
	if s.admission != nil {
		if s.routing != nil && !s.routing.SupportsConfig(value) {
			return connectivity.Program{}, domain.ErrNetworkServicesUnsupported
		}
		return s.admission.CompileProgram(value, generation, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: s.routing != nil})
	}
	if s.routing == nil {
		return compileRuntimeProgram(value, generation)
	}
	if !s.routing.SupportsConfig(value) {
		return connectivity.Program{}, domain.ErrNetworkServicesUnsupported
	}
	return connectivity.CompileForCapabilities(value, generation, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: true})
}
