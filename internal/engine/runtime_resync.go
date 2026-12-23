package engine

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

const resyncBatchSize = 32
const resyncConflictLimit = 65536

type resyncCommand struct {
	watermark uint64
	run       func()
	done      chan struct{}
}

type resyncPass struct {
	conflicts map[domain.ConntrackIdentity]struct{}
	overflow  bool
}

func conflictKeys(id domain.ConntrackIdentity) (domain.ConntrackIdentity, domain.ConntrackIdentity) {
	tuple, kernel := id, id
	tuple.ID, tuple.KernelStart = 0, 0
	kernel.Original, kernel.KernelStart = domain.Tuple{}, 0
	return tuple, kernel
}

func (p *resyncPass) touch(id domain.ConntrackIdentity) {
	if p.overflow {
		return
	}
	tuple, kernel := conflictKeys(id)
	if !tuple.Original.Valid() && kernel.ID == 0 {
		p.overflow = true
		return
	}
	for _, key := range []domain.ConntrackIdentity{tuple, kernel} {
		if !key.Original.Valid() && key.ID == 0 {
			continue
		}
		if _, found := p.conflicts[key]; found {
			continue
		}
		if len(p.conflicts) >= resyncConflictLimit {
			p.overflow = true
			return
		}
		p.conflicts[key] = struct{}{}
	}
}

func (p *resyncPass) touched(id domain.ConntrackIdentity) bool {
	tuple, kernel := conflictKeys(id)
	_, tupleMatch := p.conflicts[tuple]
	_, kernelMatch := p.conflicts[kernel]
	return tupleMatch || kernelMatch
}

func (r *Runtime) consume(ctx context.Context) {
	var applied uint64
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-r.queue:
			r.applyEvent(event)
			applied++
		case cmd := <-r.resyncCommands:
			for applied < cmd.watermark {
				select {
				case <-ctx.Done():
					return
				case event := <-r.queue:
					r.applyEvent(event)
					applied++
				}
			}
			r.applyMu.Lock()
			cmd.run()
			r.applyMu.Unlock()
			close(cmd.done)
		}
	}
}

func (r *Runtime) runResyncCommand(ctx context.Context, run func()) error {
	r.ingestMu.Lock()
	command := resyncCommand{watermark: r.accepted, run: run, done: make(chan struct{})}
	r.ingestMu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r.resyncCommands <- command:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-command.done:
		return nil
	}
}

func (r *Runtime) wakeResync() {
	select {
	case r.resyncWake <- struct{}{}:
	default:
	}
}

func (r *Runtime) periodicResync(ctx context.Context, complete bool) {
	interval := r.resyncInterval
	if interval <= 0 {
		interval = defaultRuntimeResyncInterval
	}
	delay := interval
	backoff := time.Second
	if !complete {
		delay, backoff = time.Second, 2*time.Second
	}
	for {
		timer := time.NewTimer(delay)
		if complete {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-r.resyncWake:
				timer.Stop()
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		complete = r.resync(r.Source, ctx)
		if complete {
			delay, backoff = interval, time.Second
		} else {
			delay = min(backoff, 30*time.Second)
			backoff = min(2*backoff, 30*time.Second)
		}
	}
}

func (r *Runtime) resyncVersion() (uint64, uint64) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation, r.hostAddressGeneration
}

func (r *Runtime) resync(source conntrack.Source, parent context.Context) bool {
	r.dumpMu.Lock()
	defer r.dumpMu.Unlock()
	defer func() {
		r.mu.Lock()
		r.resyncing = false
		r.mu.Unlock()
	}()
	r.refreshHostAddresses()
	resyncID := r.resyncs.Add(1)
	defer r.abortOpenConnectionResync(resyncID)
	started := time.Now().UTC()
	r.mu.Lock()
	r.resyncing, r.lastResyncStarted = true, started
	r.mu.Unlock()
	limits := conntrack.DumpLimits{MaxRecords: 200000, MaxBytes: 256 << 20, Deadline: 30 * time.Second}
	ctx, cancel := context.WithTimeout(parent, limits.Deadline)
	defer cancel()
	pass := &resyncPass{conflicts: make(map[domain.ConntrackIdentity]struct{})}
	var candidates []session.ObservationToken
	var generation, topology, loss uint64
	if err := r.runResyncCommand(parent, func() {
		if ctx.Err() != nil {
			return
		}
		r.activeResync = pass
		generation, topology = r.resyncVersion()
		loss = r.lossVersion.Load()
		candidates = r.Store.ObservationTokens()
		r.beginConnectionResync(resyncID)
	}); err != nil {
		return false
	}
	batch := make([]conntrack.Record, 0, resyncBatchSize)
	flush := func() error {
		records := batch
		batch = batch[:0]
		var rejected bool
		err := r.runResyncCommand(parent, func() {
			currentGeneration, currentTopology := r.resyncVersion()
			rejected = ctx.Err() != nil || pass.overflow || loss != r.lossVersion.Load() || currentGeneration != generation || currentTopology != topology
			if rejected {
				return
			}
			for _, record := range records {
				if !pass.touched(record.Identity) {
					r.connectionDumpRecord(resyncID, record)
					// A retired flow seen in the dump must remain fenced.
					r.Store.ObserveRetirement(domain.ConntrackIdentity(record.Identity))
					r.applyRecord(record, time.Now().UTC(), conntrack.EventUpdate, false)
				}
			}
		})
		if err == nil && rejected {
			return conntrack.ErrDumpIncomplete
		}
		return err
	}
	result, err := source.Dump(ctx, limits, func(record conntrack.Record) error {
		batch = append(batch, record)
		if len(batch) == resyncBatchSize {
			return flush()
		}
		return nil
	})
	if len(batch) != 0 && ctx.Err() == nil {
		err = errors.Join(err, flush())
	}
	finished := time.Now().UTC()
	r.lastDumpBytes.Store(uint64(result.Bytes))
	r.lastDumpMillis.Store(uint64(finished.Sub(started) / time.Millisecond))
	var complete bool
	if commandErr := r.runResyncCommand(parent, func() {
		r.activeResync = nil
		currentGeneration, currentTopology := r.resyncVersion()
		complete = err == nil && ctx.Err() == nil && result.Complete && !pass.overflow &&
			generation == currentGeneration && topology == currentTopology && loss == r.lossVersion.Load()
		failure := string(result.Failure)
		switch {
		case pass.overflow:
			failure = "conflict_limit"
		case ctx.Err() != nil:
			failure = "timeout"
		case loss != r.lossVersion.Load():
			failure = "event_loss"
		case generation != currentGeneration || topology != currentTopology:
			failure = "generation_changed"
		case !complete && failure == "":
			failure = "interrupted"
		}
		r.recordResyncOutcome(result, started, finished, complete, failure, err)
		r.endConnectionResync(resyncID, complete)
	}); commandErr != nil {
		return false
	}
	if complete {
		kept := candidates[:0]
		for _, candidate := range candidates {
			if !pass.touched(candidate.Identity) {
				kept = append(kept, candidate)
			}
		}
		candidates = r.Store.FilterObservationTokens(kept)
		r.missingMu.Lock()
		probes := make(map[domain.ConntrackIdentity]time.Time)
		for _, candidate := range candidates {
			if previous, ok := r.missingProbes[candidate.Identity]; ok {
				probes[candidate.Identity] = previous
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			a, b := candidates[i], candidates[j]
			if !probes[a.Identity].Equal(probes[b.Identity]) {
				return probes[a.Identity].Before(probes[b.Identity])
			}
			return a.Observed.Before(b.Observed)
		})
		r.missingProbes = probes
		r.missing = candidates
		r.missingGeneration, r.missingTopology, r.missingLoss = generation, topology, loss
		r.missingMu.Unlock()
	}
	return complete
}

func (r *Runtime) recordResyncOutcome(result conntrack.DumpResult, started, finished time.Time, complete bool, failure string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastResyncStarted = started
	r.lastResyncRecords = result.Records
	if complete {
		r.lastCompleteResync = finished
		r.lastResyncReason, r.lastResyncFailure = "", ""
		if !r.eventSourceFailed {
			r.degraded = false
			r.lastError = ""
		}
		return
	}
	r.dumpIncomplete.Add(1)
	r.degraded = true
	r.lastResyncFailure = failure
	switch {
	case failure == "conflict_limit":
		r.lastResyncReason = "observation conflict ledger reached capacity"
	case result.Reason != "":
		r.lastResyncReason = result.Reason
	case err != nil:
		r.lastResyncReason = err.Error()
	default:
		r.lastResyncReason = "resync interrupted or observation gap"
	}
	if !r.eventSourceFailed {
		r.lastError = r.lastResyncReason
	}
}
