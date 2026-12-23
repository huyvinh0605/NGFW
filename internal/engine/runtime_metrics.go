package engine

import (
	"context"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
)

func deltaCPU(before, after conntrack.KernelSample, counter func(conntrack.CPUCounters) *uint32) *uint64 {
	if before.BootID != after.BootID || before.Namespace != after.Namespace ||
		len(before.CPUs) != len(after.CPUs) || len(after.CPUs) == 0 {
		return nil
	}
	var sum uint64
	for id, cpu := range after.CPUs {
		previous := counter(before.CPUs[id])
		current := counter(cpu)
		if previous == nil || current == nil || *current < *previous {
			return nil
		}
		sum += uint64(*current - *previous)
	}
	return &sum
}

func (r *Runtime) sampleKernelMetrics(ctx context.Context, source conntrack.KernelMetricsSource) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var before conntrack.KernelSample
	for {
		probe, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		after := source.KernelMetrics(probe)
		cancel()
		now := time.Now().UTC()
		if after.Count != nil || after.Max != nil || len(after.CPUs) > 0 {
			sample := domain.M2ConntrackStats{
				Count: after.Count, Max: after.Max, SampledAt: &now, Status: "available",
				InsertFailed: deltaCPU(before, after, func(v conntrack.CPUCounters) *uint32 { return v.InsertFailed }),
				Drop:         deltaCPU(before, after, func(v conntrack.CPUCounters) *uint32 { return v.Drop }),
				EarlyDrop:    deltaCPU(before, after, func(v conntrack.CPUCounters) *uint32 { return v.EarlyDrop }),
			}
			r.mu.Lock()
			r.kernelMetrics = sample
			r.mu.Unlock()
		}
		before = after
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runtime) m2Stats() *domain.M2Stats {
	r.mu.RLock()
	kernel, resyncing := r.kernelMetrics, r.resyncing
	started, complete, records, reason, failure := r.lastResyncStarted, r.lastCompleteResync, r.lastResyncRecords, r.lastResyncReason, r.lastResyncFailure
	r.mu.RUnlock()
	if kernel.SampledAt == nil {
		kernel.Status = "unavailable"
	} else if time.Since(*kernel.SampledAt) > 15*time.Second {
		kernel.Status = "stale"
	}
	r.missingMu.Lock()
	pending := len(r.missing)
	var oldest int64
	now := time.Now()
	for _, token := range r.missing {
		oldest = max(oldest, int64(now.Sub(token.Observed)/time.Second))
	}
	r.missingMu.Unlock()
	resync := domain.M2ResyncStats{Status: "initializing", Records: records, Bytes: r.lastDumpBytes.Load(), DurationMs: r.lastDumpMillis.Load(), Reason: reason, Failure: failure, Pending: pending, OldestSeconds: oldest}
	if !complete.IsZero() {
		resync.LastComplete, resync.Status = &complete, "complete"
	}
	if !started.IsZero() {
		resync.StartedAt = &started
	}
	if reason != "" {
		resync.Status = "incomplete"
	}
	if resyncing {
		resync.Status = "running"
	}
	store, q := r.Store.Stats(), r.counters
	return &domain.M2Stats{
		Conntrack:      kernel,
		Ingest:         domain.M2IngestStats{NetlinkLoss: r.netlinkLoss.Load(), QueueRejected: r.queueDrops.Load(), RingOverwritten: r.Events.Dropped(), QueueDepth: len(r.queue), QueueHighWater: r.queueHighWater.Load()},
		Resync:         resync,
		Store:          domain.M2StoreStats{Active: store.Active, Capacity: r.Store.Capacity(), Rejected: store.CapacityDrops},
		CounterRefresh: domain.M2CounterStats{Pending: len(q.jobs), Merged: q.merged.Load(), Completed: q.completed.Load(), Timeout: q.timedOut.Load(), Skipped: q.skipped.Load()},
	}
}
