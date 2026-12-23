package runtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// NativePools is the native portion of F10 preparation, not proof that the
// Squid/broker/listeners or engine activation are ready. Pools are partitioned
// by immutable profile; total process count is exactly the configured count,
// never count multiplied by the number of profiles. Each referenced profile
// needs at least one assigned slot; insufficient capacity fails preparation.
type NativePools struct {
	mu            sync.Mutex
	pools         map[string]*waf.Pool
	launchers     []*WorkerLauncher
	queue         chan struct{}
	ready, closed bool
}

type NativePoolsStatus struct {
	Ready    bool
	Profiles map[string]waf.PoolStatus
}

func PrepareNativePools(ctx context.Context, configs []WorkerLaunchConfig, totalWorkers, pending int) (*NativePools, error) {
	if ctx == nil || ctx.Err() != nil || totalWorkers < 1 || totalWorkers > 16 || pending < 0 || pending > 128 || len(configs) < 1 || len(configs) > totalWorkers {
		return nil, ErrResource
	}
	capacity := configs[0].Capacity
	epoch := configs[0].Artifacts.RuntimeEpoch
	bundle := configs[0].Bundle
	if bundle == nil {
		return nil, ErrResource
	}
	var limits []ProcessLimits
	seen := map[string]bool{}
	for _, c := range configs {
		if c.Bundle == nil || c.Bundle.pin != bundle.pin || c.Bundle.root != bundle.root || c.Capacity == nil || c.Capacity != capacity || c.Count < 1 || c.Count > totalWorkers || c.Artifacts.RuntimeEpoch != epoch || seen[c.Artifacts.ProfileDigest] {
			return nil, ErrResource
		}
		seen[c.Artifacts.ProfileDigest] = true
		for i := 0; i < c.Count; i++ {
			limits = append(limits, c.Resources)
		}
		if len(limits) > totalWorkers {
			return nil, ErrResource
		}
	}
	if len(limits) != totalWorkers {
		return nil, ErrResource
	}
	allocations, err := capacity.reserveSet(limits)
	if err != nil {
		return nil, err
	}
	n := &NativePools{pools: map[string]*waf.Pool{}, queue: make(chan struct{}, totalWorkers+pending)}
	assigned := 0
	fail := func(cause error) (*NativePools, error) {
		for _, a := range allocations[assigned:] {
			a.release()
		}
		// Even when prepare's deadline expires, bounded cleanup owns all children.
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return n, errors.Join(cause, n.Close(cleanup))
	}
	// Construct all launchers before starting any child. Each verifies the
	// deployment files and takes ownership of its part of the atomic reserve.
	for _, c := range configs {
		launcher, e := NewWorkerLauncher(ctx, c)
		if e != nil {
			return fail(e)
		}
		launcher.assignReservations(allocations[assigned : assigned+c.Count])
		assigned += c.Count
		n.launchers = append(n.launchers, launcher)
		pool, e := waf.NewPool(waf.PoolConfig{Count: c.Count, Pending: pending, Artifacts: c.Artifacts, Limits: c.Limits})
		if e != nil {
			return fail(e)
		}
		n.pools[c.Artifacts.ProfileDigest] = pool
	}
	for i, c := range configs {
		if e := n.pools[c.Artifacts.ProfileDigest].Start(ctx, n.launchers[i].Spawn); e != nil {
			return fail(e)
		}
	}
	n.ready = true
	if !n.Snapshot().Ready {
		return fail(ErrResource)
	}
	return n, nil
}

func (n *NativePools) Snapshot() NativePoolsStatus {
	if n == nil {
		return NativePoolsStatus{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	out := NativePoolsStatus{Ready: n.ready && !n.closed, Profiles: make(map[string]waf.PoolStatus, len(n.pools))}
	for key, p := range n.pools {
		s := p.Snapshot()
		out.Profiles[key] = s
		out.Ready = out.Ready && s.Ready
	}
	return out
}

func (n *NativePools) Inspect(ctx context.Context, job waf.WorkerJob, lease *body.BudgetLease, from, native body.Owner) (waf.InspectionResult, error) {
	if n == nil || ctx == nil || ctx.Err() != nil {
		return waf.InspectionResult{}, waf.ErrUnavailable
	}
	n.mu.Lock()
	p := n.pools[job.Header.Binding.ProfileDigest]
	ready := n.ready && !n.closed && p != nil
	for _, pool := range n.pools {
		ready = ready && pool.Snapshot().Ready
	}
	n.mu.Unlock()
	if !ready {
		return waf.InspectionResult{}, waf.ErrUnavailable
	}
	select {
	case n.queue <- struct{}{}:
		defer func() { <-n.queue }()
	default:
		return waf.InspectionResult{}, body.ErrCapacity
	}
	return p.Inspect(ctx, job, lease, from, native)
}

func (n *NativePools) Close(ctx context.Context) error {
	if n == nil || ctx == nil {
		return ErrResource
	}
	n.mu.Lock()
	n.closed = true
	n.ready = false
	pools := make([]*waf.Pool, 0, len(n.pools))
	for _, p := range n.pools {
		pools = append(pools, p)
	}
	launchers := append([]*WorkerLauncher(nil), n.launchers...)
	n.mu.Unlock()
	for _, p := range pools {
		p.Stop()
	}
	var errs []error
	for _, p := range pools {
		errs = append(errs, p.Close(ctx))
	}
	for _, l := range launchers {
		errs = append(errs, l.Cleanup())
	}
	return errors.Join(errs...)
}
