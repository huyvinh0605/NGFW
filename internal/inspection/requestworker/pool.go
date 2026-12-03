// Package requestworker owns bounded synchronous Suricata inspection workers.
package requestworker

import (
	"bytes"
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/gatemetrics"
	"github.com/kltngfw/ngfw/internal/inspection/requestpcap"
)

var (
	ErrInvalidConfig = errors.New("REQUEST_WORKER_INVALID_CONFIG")
	ErrQueueFull     = errors.New("GATE_QUEUE_FULL")
	ErrUnavailable   = errors.New("GATE_SENSOR_UNAVAILABLE")
	ErrFlowIDLimit   = errors.New("REQUEST_WORKER_FLOW_ID_LIMIT")
)

type Config struct {
	RootDir                             string
	WorkerCount, QueueItems, QueueBytes int
	BuilderBytes                        int
	RequestTimeout                      time.Duration
	RestartMin, RestartMax              time.Duration
	RulesetID, RulesetHash              string
}

type Session interface {
	Run(context.Context, string, string) ([]byte, error)
	Close() error
}
type SessionFactory func(context.Context, int) (Session, error)

// ownedSession joins every concurrent close of the same process incarnation.
// Pool shutdown may detach a slot while its job is still returning from Run;
// that job must still wait for Close before removing submitted artifacts.
type ownedSession struct {
	Session
	once   sync.Once
	closed atomic.Bool
	err    error
}

func (session *ownedSession) Close() error {
	session.once.Do(func() {
		session.closed.Store(true)
		session.err = session.Session.Close()
	})
	return session.err
}

func (session *ownedSession) Ready() bool {
	return !session.closed.Load() && sessionReady(session.Session)
}

type Result struct {
	RequestID   string
	WorkerID    int
	WorkerEpoch uint64
	FlowID      uint32
	PCAPPath    string
	EVE         []byte
	Duration    time.Duration
	Inspection  *domain.RequestInspectionResult
}

type EvidenceError struct{ Code string }

func (e *EvidenceError) Error() string { return e.Code }

type Stats struct {
	QueuedItems, InFlightItems, QueuedBytes, BuilderBytes              int
	PeakBytes, PeakBuilderBytes                                        int
	Workers, WorkersReady, WorkersIdle, WorkersBusy, WorkersRecovering int
	Restarts, Builds                                                   uint64
}

type job struct {
	ctx       context.Context
	requestID string
	flowID    uint32
	pcap      []byte
	reserved  int
	enqueued  time.Time
	result    chan outcome
}
type outcome struct {
	result Result
	err    error
}
type workerSlot struct {
	session  Session
	epoch    uint64
	busy     bool
	failures int
}

type Pool struct {
	config                                                     Config
	factory                                                    SessionFactory
	ctx                                                        context.Context
	cancel                                                     context.CancelFunc
	jobs                                                       chan *job
	slots, builders                                            chan struct{}
	sessions                                                   []workerSlot
	flowID                                                     atomic.Uint32
	workers                                                    sync.WaitGroup
	mu                                                         sync.Mutex
	closed                                                     bool
	inFlight, bytes, builderBytes, peakBytes, peakBuilderBytes int
	restarts, builds                                           uint64
}

// New prepares all workers before making the pool available. Recovery after
// activation belongs to each slot and never retires an unrelated worker.
func New(parent context.Context, config Config, factory SessionFactory) (*Pool, error) {
	if parent == nil || factory == nil || config.WorkerCount < 1 || config.WorkerCount > 4 || config.QueueItems < 1 || config.QueueItems > 1024 || config.QueueBytes < 64<<10 || config.QueueBytes > 32<<20 || config.RequestTimeout < 100*time.Millisecond || config.RequestTimeout > 30*time.Second || !filepath.IsAbs(config.RootDir) {
		return nil, ErrInvalidConfig
	}
	if config.BuilderBytes == 0 {
		config.BuilderBytes = config.WorkerCount * (4<<20 + 128<<10)
	}
	if config.RestartMin == 0 {
		config.RestartMin = 250 * time.Millisecond
	}
	if config.RestartMax == 0 {
		config.RestartMax = 5 * time.Second
	}
	if config.BuilderBytes < 1 || config.BuilderBytes > 32<<20 || config.RestartMin <= 0 || config.RestartMax < config.RestartMin || config.RestartMax > 30*time.Second {
		return nil, ErrInvalidConfig
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(config.RootDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Stat(config.RootDir)
	if err != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalidConfig
	}
	ctx, cancel := context.WithCancel(parent)
	pool := &Pool{config: config, factory: factory, ctx: ctx, cancel: cancel, jobs: make(chan *job, config.QueueItems), slots: make(chan struct{}, config.QueueItems+config.WorkerCount), builders: make(chan struct{}, config.WorkerCount), sessions: make([]workerSlot, config.WorkerCount)}
	for id := range pool.sessions {
		session, err := factory(ctx, id)
		if err != nil || session == nil {
			cancel()
			if session != nil {
				_ = session.Close()
			}
			for _, slot := range pool.sessions {
				if slot.session != nil {
					_ = slot.session.Close()
				}
			}
			if err == nil {
				err = ErrUnavailable
			}
			return nil, err
		}
		pool.sessions[id] = workerSlot{session: &ownedSession{Session: session}, epoch: 1}
	}
	for id := range pool.sessions {
		pool.workers.Add(1)
		go pool.worker(id)
	}
	return pool, nil
}

func sessionReady(session Session) bool {
	if session == nil {
		return false
	}
	if health, ok := session.(interface{ Ready() bool }); ok {
		return health.Ready()
	}
	return true
}
func (pool *Pool) readyLocked() int {
	ready := 0
	for _, slot := range pool.sessions {
		if sessionReady(slot.session) {
			ready++
		}
	}
	return ready
}

// Inspect reserves capture and scratch bytes before Build. Reservations remain
// owned by the queued/running job until the detector is stopped or completed.
func (pool *Pool) Inspect(ctx context.Context, requestID string, request inspection.GateHTTPRequest) (Result, error) {
	if pool == nil || ctx == nil || requestID == "" {
		return Result{}, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	select {
	case pool.slots <- struct{}{}:
	default:
		return Result{}, ErrQueueFull
	}
	queued := false
	defer func() {
		if !queued {
			<-pool.slots
		}
	}()
	callCtx, cancel := context.WithTimeout(ctx, pool.config.RequestTimeout)
	defer cancel()
	builderWait := gatemetrics.Start()
	select {
	case pool.builders <- struct{}{}:
		gatemetrics.Finish(gatemetrics.BuilderWait, builderWait)
	case <-callCtx.Done():
		gatemetrics.Finish(gatemetrics.BuilderWait, builderWait)
		return Result{}, callCtx.Err()
	case <-pool.ctx.Done():
		gatemetrics.Finish(gatemetrics.BuilderWait, builderWait)
		return Result{}, ErrUnavailable
	}
	building := true
	defer func() {
		if building {
			<-pool.builders
		}
	}()
	if err := callCtx.Err(); err != nil {
		return Result{}, err
	}
	size, err := requestpcap.Measure(request)
	if err != nil {
		return Result{}, err
	}
	pool.mu.Lock()
	if pool.closed || pool.ctx.Err() != nil || pool.readyLocked() == 0 {
		pool.mu.Unlock()
		return Result{}, ErrUnavailable
	}
	if size.CaptureBytes > pool.config.QueueBytes-pool.bytes || size.ScratchBytes > pool.config.BuilderBytes-pool.builderBytes {
		pool.mu.Unlock()
		return Result{}, ErrQueueFull
	}
	pool.bytes += size.CaptureBytes
	pool.builderBytes += size.ScratchBytes
	pool.inFlight++
	pool.peakBytes = max(pool.peakBytes, pool.bytes)
	pool.peakBuilderBytes = max(pool.peakBuilderBytes, pool.builderBytes)
	pool.mu.Unlock()
	defer func() {
		if !queued {
			pool.mu.Lock()
			pool.bytes -= size.CaptureBytes
			pool.inFlight--
			pool.mu.Unlock()
		}
	}()
	defer func() {
		if building {
			pool.mu.Lock()
			pool.builderBytes -= size.ScratchBytes
			pool.mu.Unlock()
		}
	}()
	var flowID uint32
	for {
		previous := pool.flowID.Load()
		if previous == ^uint32(0) {
			return Result{}, ErrFlowIDLimit
		}
		if pool.flowID.CompareAndSwap(previous, previous+1) {
			flowID = previous + 1
			break
		}
	}
	buildStarted := gatemetrics.Start()
	pcap, err := requestpcap.Build(request, flowID)
	gatemetrics.Finish(gatemetrics.BuildPCAP, buildStarted)
	pool.mu.Lock()
	pool.builds++
	pool.builderBytes -= size.ScratchBytes
	pool.mu.Unlock()
	<-pool.builders
	building = false
	if err != nil {
		return Result{}, err
	}
	if len(pcap) != size.CaptureBytes {
		return Result{}, ErrInvalidConfig
	}
	work := &job{ctx: callCtx, requestID: requestID, flowID: flowID, pcap: pcap, reserved: size.CaptureBytes, enqueued: time.Now(), result: make(chan outcome, 1)}
	pool.mu.Lock()
	if pool.closed || pool.ctx.Err() != nil || pool.readyLocked() == 0 {
		pool.mu.Unlock()
		return Result{}, ErrUnavailable
	}
	if err := callCtx.Err(); err != nil {
		pool.mu.Unlock()
		return Result{}, err
	}
	select {
	case pool.jobs <- work:
		queued = true
	default:
		pool.mu.Unlock()
		return Result{}, ErrQueueFull
	}
	pool.mu.Unlock()
	select {
	case value := <-work.result:
		if err := callCtx.Err(); err != nil {
			return Result{}, err
		}
		return value.result, value.err
	case <-callCtx.Done():
		return Result{}, callCtx.Err()
	case <-pool.ctx.Done():
		return Result{}, ErrUnavailable
	}
}

func (pool *Pool) Stats() Stats {
	if pool == nil {
		return Stats{}
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	stats := Stats{QueuedItems: len(pool.jobs), InFlightItems: pool.inFlight, QueuedBytes: pool.bytes, BuilderBytes: pool.builderBytes, PeakBytes: pool.peakBytes, PeakBuilderBytes: pool.peakBuilderBytes, Workers: len(pool.sessions), Restarts: pool.restarts, Builds: pool.builds}
	if pool.closed || pool.ctx.Err() != nil {
		return stats
	}
	for _, slot := range pool.sessions {
		if sessionReady(slot.session) {
			stats.WorkersReady++
			if slot.busy {
				stats.WorkersBusy++
			} else {
				stats.WorkersIdle++
			}
		} else {
			stats.WorkersRecovering++
		}
	}
	return stats
}

func (pool *Pool) Close() {
	if pool == nil {
		return
	}
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		return
	}
	pool.closed = true
	pool.cancel()
	sessions := make([]Session, 0, len(pool.sessions))
	for i := range pool.sessions {
		if pool.sessions[i].session != nil {
			sessions = append(sessions, pool.sessions[i].session)
			pool.sessions[i].session = nil
		}
	}
	pool.mu.Unlock()
	for _, session := range sessions {
		_ = session.Close()
	}
	pool.workers.Wait()
	for {
		select {
		case work := <-pool.jobs:
			pool.finish(work, Result{}, ErrUnavailable)
		default:
			return
		}
	}
}

func (pool *Pool) retire(id int, epoch uint64, session Session) {
	pool.mu.Lock()
	owned := pool.sessions[id].epoch == epoch && pool.sessions[id].session != nil && session != nil
	if owned {
		pool.sessions[id].session = nil
		pool.sessions[id].busy = false
		pool.sessions[id].failures++
	}
	noneReady := pool.readyLocked() == 0
	pool.mu.Unlock()
	// Detaching ownership does not complete process retirement. Close is
	// serialized by ownedSession, including a concurrent Pool.Close call.
	if session != nil {
		_ = session.Close()
	}
	if noneReady {
		for {
			select {
			case work := <-pool.jobs:
				pool.finish(work, Result{}, ErrUnavailable)
			default:
				return
			}
		}
	}
}

func (pool *Pool) restore(id int) Session {
	for pool.ctx.Err() == nil {
		pool.mu.Lock()
		failures := pool.sessions[id].failures
		pool.mu.Unlock()
		delay := pool.config.RestartMin
		for n := 1; n < failures && delay < pool.config.RestartMax; n++ {
			delay = min(delay*2, pool.config.RestartMax)
		}
		delay += time.Duration(rand.Int63n(max(int64(delay/4), 1)))
		timer := time.NewTimer(delay)
		select {
		case <-pool.ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		session, err := pool.factory(pool.ctx, id)
		if err != nil || session == nil {
			if session != nil {
				_ = session.Close()
			}
			pool.mu.Lock()
			pool.sessions[id].failures++
			pool.mu.Unlock()
			continue
		}
		session = &ownedSession{Session: session}
		pool.mu.Lock()
		if pool.closed || pool.ctx.Err() != nil {
			pool.mu.Unlock()
			_ = session.Close()
			return nil
		}
		slot := &pool.sessions[id]
		slot.session = session
		slot.epoch++
		pool.restarts++
		pool.mu.Unlock()
		return session
	}
	return nil
}

func (pool *Pool) worker(id int) {
	defer pool.workers.Done()
	pool.mu.Lock()
	session := pool.sessions[id].session
	epoch := pool.sessions[id].epoch
	pool.mu.Unlock()
	defer func() { pool.retire(id, epoch, session) }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for pool.ctx.Err() == nil {
		if !sessionReady(session) {
			pool.retire(id, epoch, session)
			session = pool.restore(id)
			pool.mu.Lock()
			epoch = pool.sessions[id].epoch
			pool.mu.Unlock()
			if session == nil {
				return
			}
		}
		select {
		case <-pool.ctx.Done():
			return
		case <-ticker.C:
			continue
		case work := <-pool.jobs:
			if err := work.ctx.Err(); err != nil {
				pool.finish(work, Result{}, err)
				continue
			}
			if !sessionReady(session) {
				// The process may exit while this worker is blocked in select.
				// This job has not been submitted. Keep its reservation and
				// give a healthy worker the opportunity to process it.
				pool.retire(id, epoch, session)
				session = nil
				if pool.Stats().WorkersReady == 0 {
					pool.finish(work, Result{}, ErrUnavailable)
					continue
				}
				select {
				case pool.jobs <- work:
				case <-work.ctx.Done():
					pool.finish(work, Result{}, work.ctx.Err())
				case <-pool.ctx.Done():
					pool.finish(work, Result{}, ErrUnavailable)
				}
				continue
			}
			pool.mu.Lock()
			pool.sessions[id].busy = true
			epoch = pool.sessions[id].epoch
			pool.mu.Unlock()
			gatemetrics.Observe(gatemetrics.QueueWait, time.Since(work.enqueued))
			start := time.Now()
			result, err := pool.run(work, id, epoch, session)
			result.Duration = time.Since(start)
			if result.Inspection != nil {
				result.Inspection.DurationMS = result.Duration.Milliseconds()
			}
			pool.mu.Lock()
			pool.sessions[id].busy = false
			if err == nil {
				pool.sessions[id].failures = 0
			}
			current := pool.sessions[id].session
			pool.mu.Unlock()
			pool.finish(work, result, err)
			// run retires a submitted, failed or invalid-evidence job before cleanup.
			if current == nil {
				session = nil
			}
		}
	}
}

func (pool *Pool) run(work *job, id int, epoch uint64, session Session) (Result, error) {
	ctx, cancel := context.WithCancel(work.ctx)
	stop := context.AfterFunc(pool.ctx, cancel)
	defer func() { stop(); cancel() }()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	ioStarted := gatemetrics.Start()
	directory, err := os.MkdirTemp(pool.config.RootDir, "job-")
	if err != nil {
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0700); err != nil {
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	output := filepath.Join(directory, "output")
	if err := os.Mkdir(output, 0700); err != nil {
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	pcapPath := filepath.Join(directory, "request.pcap")
	if err := os.WriteFile(pcapPath, work.pcap, 0600); err != nil {
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	gatemetrics.Finish(gatemetrics.JobIO, ioStarted)
	started := time.Now()
	eve, err := session.Run(ctx, pcapPath, output)
	if err != nil {
		pool.retire(id, epoch, session)
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	result := Result{RequestID: work.requestID, WorkerID: id, WorkerEpoch: epoch, FlowID: work.flowID, PCAPPath: pcapPath, EVE: eve, Duration: time.Since(started)}
	if len(eve) == 0 || len(eve) > maxEVEBytes {
		pool.retire(id, epoch, session)
		return Result{}, ErrUnavailable
	}
	if pool.config.RulesetID != "" {
		validationStarted := gatemetrics.Start()
		inspection, err := pool.validateCompletedEVE(ctx, &result, output, session)
		gatemetrics.Finish(gatemetrics.ValidateEVE, validationStarted)
		if err != nil {
			pool.retire(id, epoch, session)
			return Result{}, err
		}
		result.Inspection = &inspection
	}
	return result, nil
}

func (pool *Pool) finish(work *job, result Result, err error) {
	pool.mu.Lock()
	pool.inFlight--
	pool.bytes -= work.reserved
	pool.mu.Unlock()
	<-pool.slots
	work.result <- outcome{result: result, err: err}
}

// Socket queue state and output flushes are observed at different times. An
// incomplete append must be retried until terminal evidence or the deadline.
func (pool *Pool) validateCompletedEVE(ctx context.Context, result *Result, output string, session Session) (domain.RequestInspectionResult, error) {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		inspection := NormalizeEVE(*result, pool.config.RulesetID, pool.config.RulesetHash)
		if inspection.Completed {
			return inspection, nil
		}
		incomplete := inspection.ErrorCode == EVEErrorIncomplete || !bytes.HasSuffix(result.EVE, []byte("\n"))
		if !incomplete {
			return inspection, &EvidenceError{Code: inspection.ErrorCode}
		}
		select {
		case <-ctx.Done():
			return inspection, ctx.Err()
		case <-ticker.C:
		}
		if !sessionReady(session) {
			return inspection, ErrUnavailable
		}
		data, err := readBoundedEVE(filepath.Join(output, "eve.json"))
		if errors.Is(err, ErrOutputUnavailable) {
			continue
		}
		if err != nil {
			return inspection, err
		}
		result.EVE = data
	}
}
