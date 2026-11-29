package status

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

// Runtime is the cache-only optional engine read surface. Assembly supplies
// worker snapshots through Cache.Publish and availability through SetCapabilities.
// It is not a second configuration authority and does not enable M5 mutations.
type Runtime struct {
	Cache        *Cache
	mu           sync.RWMutex
	capabilities domain.NetworkServicesCapabilities
}

func NewRuntime(clock ns.Clock, capabilities domain.NetworkServicesCapabilities) (*Runtime, error) {
	cache, err := New(clock)
	if err != nil {
		return nil, err
	}
	r := &Runtime{Cache: cache}
	if err = r.SetCapabilities(capabilities); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Runtime) SetCapabilities(value domain.NetworkServicesCapabilities) error {
	// Mutation deadlines/readiness require the later paired activation assembly.
	if value.ConfigMutationTimeoutMS != 0 || value.ProductionReady {
		return domain.ErrNetworkServicesUnsupported
	}
	if err := domain.ValidateNetworkServicesCapabilities(value); err != nil {
		return err
	}
	raw, _ := json.Marshal(value)
	var detached domain.NetworkServicesCapabilities
	_ = json.Unmarshal(raw, &detached)
	r.mu.Lock()
	r.capabilities = detached
	r.mu.Unlock()
	return nil
}

func (r *Runtime) NetworkServicesCapabilities(ctx context.Context) (domain.NetworkServicesCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return domain.NetworkServicesCapabilities{}, err
	}
	r.mu.RLock()
	raw, _ := json.Marshal(r.capabilities)
	r.mu.RUnlock()
	var out domain.NetworkServicesCapabilities
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (r *Runtime) NetworkServicesStatus(ctx context.Context, q domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	return r.Cache.Status(ctx, q)
}
