package engine

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type counterRequest struct {
	candidate  domain.RuntimeSession
	done       chan struct{}
	retryAfter time.Time
}

type counterQueue struct {
	mu                                   sync.Mutex
	jobs                                 chan *counterRequest
	pending                              map[string]*counterRequest
	merged, skipped, completed, timedOut atomic.Uint64
}

func newCounterQueue() *counterQueue {
	return &counterQueue{jobs: make(chan *counterRequest, 64), pending: make(map[string]*counterRequest)}
}

func counterSample(value domain.RuntimeSession) time.Time {
	orig, reply := value.Quality.CountersOriginalObservedAt, value.Quality.CountersReplyObservedAt
	if orig == nil || reply == nil {
		return time.Time{}
	}
	if orig.Before(*reply) {
		return *orig
	}
	return *reply
}

func (r *Runtime) schedulePageCounters(items []domain.RuntimeSession) {
	eligible := make([]int, 0, len(items))
	now := time.Now()
	for i, item := range items {
		if item.Identity.ID != 0 && now.Sub(counterSample(item)) >= 2*time.Second {
			eligible = append(eligible, i)
		}
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		return counterSample(items[eligible[i]]).Before(counterSample(items[eligible[j]]))
	})
	for _, i := range eligible[:min(maxQueryCounterRefresh, len(eligible))] {
		r.scheduleCounter(items[i])
	}
}

func (r *Runtime) scheduleCounter(value domain.RuntimeSession) <-chan struct{} {
	if value.Identity.ID == 0 || !value.Identity.Original.Valid() || time.Since(counterSample(value)) < 2*time.Second {
		return nil
	}
	r.mu.RLock()
	running := r.runCtx != nil && r.runCtx.Err() == nil
	r.mu.RUnlock()
	if !running {
		return nil
	}
	q := r.counters
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	for id, job := range q.pending {
		if !job.retryAfter.IsZero() && !job.retryAfter.After(now) {
			delete(q.pending, id)
		}
	}
	if job := q.pending[value.SessionID]; job != nil {
		if job.candidate.Identity == value.Identity {
			q.merged.Add(1)
			return job.done
		}
		if job.retryAfter.IsZero() {
			return nil
		}
	}
	job := &counterRequest{candidate: value, done: make(chan struct{})}
	select {
	case q.jobs <- job:
		q.pending[value.SessionID] = job
		return job.done
	default:
		q.skipped.Add(1)
		return nil
	}
}

func (r *Runtime) waitForCounters(ctx context.Context, value domain.RuntimeSession) {
	ctx, cancel := context.WithTimeout(ctx, queryCounterRefreshTimeout)
	defer cancel()
	if done := r.scheduleCounter(value); done != nil {
		select {
		case <-ctx.Done():
		case <-done:
		}
	}
}

func (r *Runtime) startCounterWorkers(ctx context.Context) {
	q := r.counters
	tokens := make(chan struct{}, 2)
	tokens <- struct{}{}
	tokens <- struct{}{}
	r.startWorker(func() {
		ticker := time.NewTicker(time.Second / 16)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				select {
				case tokens <- struct{}{}:
				default:
				}
			}
		}
	})
	for i := 0; i < 2; i++ {
		r.startWorker(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-q.jobs:
					select {
					case <-ctx.Done():
						return
					case <-tokens:
					}
					probe, cancel := context.WithTimeout(ctx, queryCounterRefreshTimeout)
					if current, ok := r.Store.Get(job.candidate.SessionID); ok && current.Identity == job.candidate.Identity && time.Since(counterSample(current)) >= 2*time.Second {
						r.refreshCounters(probe, current)
					}
					if probe.Err() == context.DeadlineExceeded {
						q.timedOut.Add(1)
					}
					cancel()
					q.mu.Lock()
					job.retryAfter = time.Now().Add(2 * time.Second)
					q.completed.Add(1)
					close(job.done)
					q.mu.Unlock()
				}
			}
		})
	}
}
