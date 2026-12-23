package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

type Runtime struct {
	lastResyncFailure string
	Store             *session.RuntimeStore
	Source            conntrack.Source
	Events            *RuntimeEventRing

	mu                                              sync.RWMutex
	program                                         connectivity.Program
	generation                                      uint64
	started, degraded, eventSourceFailed, resyncing bool
	lastError                                       string
	runCtx                                          context.Context
	cancel                                          context.CancelFunc
	workers                                         sync.WaitGroup
	hostAddressSource                               func() ([]netip.Addr, error)
	hostAddresses                                   map[netip.Addr]struct{}
	hostAddressGeneration                           uint64

	applyMu    sync.Mutex
	guardMu    sync.Mutex
	guards     GuardEnforcer
	blocks     map[string]domain.TemporaryBlock
	revoked    map[string]domain.RuntimeSession
	maxRevoked int
	inspection *InspectionRuntime

	ingestMu                                             sync.Mutex
	accepted                                             uint64
	queue                                                chan conntrack.Event
	queueDrops, queueHighWater, netlinkLoss, lossVersion atomic.Uint64

	dumpMu                                                 sync.Mutex
	resyncCommands                                         chan resyncCommand
	activeResync                                           *resyncPass
	connectionInput                                        atomic.Pointer[connectionInputLog]
	resyncWake                                             chan struct{}
	resyncInterval                                         time.Duration
	lastResyncStarted, lastCompleteResync                  time.Time
	lastResyncRecords                                      int
	lastResyncReason                                       string
	resyncs, dumpIncomplete, lastDumpBytes, lastDumpMillis atomic.Uint64

	missingMu                                              sync.Mutex
	missing                                                []session.ObservationToken
	missingProbes                                          map[domain.ConntrackIdentity]time.Time
	missingLoss, missingGeneration, missingTopology        uint64
	getChecks, getUnavailable, expiryBacklog, expiryOldest atomic.Uint64

	refreshSlots                            chan struct{}
	counters                                *counterQueue
	sessionUpdates                          *sessionUpdateStore
	kernelMetrics                           domain.M2ConntrackStats
	trackingDrops, created, updated, closed atomic.Uint64
}

const defaultRuntimeResyncInterval = 30 * time.Second

const (
	maxQueryCounterRefresh     = 8
	queryCounterRefreshTimeout = 750 * time.Millisecond
)

type GuardEnforcer interface {
	AddSourceBlock(context.Context, string, time.Time) error
	RemoveSourceBlock(context.Context, string) error
	RevokeSession(context.Context, domain.RuntimeSession) error
	ReleaseSession(context.Context, domain.RuntimeSession) error
}

func NewRuntime(source conntrack.Source, program connectivity.Program, generation uint64, limits session.RuntimeLimits) *Runtime {
	if generation == 0 {
		generation = program.Generation
	}
	program.Generation = generation
	store := session.NewRuntimeStore(limits)
	queueSize := limits.MaxEventQueue
	if queueSize <= 0 {
		queueSize = session.DefaultRuntimeLimits().MaxEventQueue
	}
	return &Runtime{Store: store, Source: source, Events: NewRuntimeEventRing(queueSize), sessionUpdates: newSessionUpdateStore(), program: program, generation: generation, blocks: map[string]domain.TemporaryBlock{}, revoked: map[string]domain.RuntimeSession{}, maxRevoked: 10000, queue: make(chan conntrack.Event, queueSize), refreshSlots: make(chan struct{}, 2), counters: newCounterQueue(), resyncCommands: make(chan resyncCommand), resyncWake: make(chan struct{}, 1), resyncInterval: defaultRuntimeResyncInterval}
}

// RefreshSessionCounters reads one exact kernel flow for an API query. Kernel
// events may omit counters and a short flow can finish before the next bounded
// dump. A failed or ambiguous Get leaves the tracked session partial; it is
// never evidence that the kernel flow has disappeared.
func (r *Runtime) RefreshSessionCounters(ctx context.Context, candidate domain.RuntimeSession) {
	if r == nil || r.Source == nil || candidate.Identity.ID == 0 || !candidate.Identity.Original.Valid() {
		return
	}
	select {
	case r.refreshSlots <- struct{}{}:
		defer func() { <-r.refreshSlots }()
	default:
		return
	}
	r.refreshCounters(ctx, candidate)
}

func (r *Runtime) refreshCounters(ctx context.Context, candidate domain.RuntimeSession) {
	identity := candidate.Identity
	record, err := r.Source.Get(ctx, conntrack.Identity{
		BootID: identity.BootID, NetworkNS: identity.NetworkNS,
		Zone: identity.Zone, Family: identity.Family, ID: identity.ID,
		KernelStart: identity.KernelStart, Original: identity.Original,
	})
	if err != nil || ctx.Err() != nil ||
		record.Identity.BootID != identity.BootID || record.Identity.NetworkNS != identity.NetworkNS ||
		record.Identity.Zone != identity.Zone || record.Identity.Family != identity.Family ||
		record.Identity.Original != identity.Original || !record.Presence.ID || record.Identity.ID != identity.ID ||
		identity.KernelStart != 0 && (!record.Presence.Timestamp || record.Identity.KernelStart != identity.KernelStart) {
		return
	}
	// Events and dump cutovers remain serialized with this merge. Recheck the
	// incarnation after I/O so a late Get cannot recreate or overwrite a flow.
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	current, ok := r.Store.Get(candidate.SessionID)
	if !ok || current.Identity != identity || current.Revision != candidate.Revision || current.ObservationVersion != candidate.ObservationVersion || !current.LastObservedAt.Equal(candidate.LastObservedAt) ||
		!record.ObservedAt.IsZero() && current.LastObservedAt.After(record.ObservedAt) {
		return
	}
	if r.activeResync != nil {
		r.activeResync.touch(record.Identity)
	}
	r.publishConnectionInput(ConnectionObservation{Kind: "VERIFIED_PRESENT", Record: record})
	r.applyRecord(record, time.Now().UTC(), conntrack.EventUpdate, false)
}

type runtimeSink struct{ r *Runtime }

func (s runtimeSink) TryEnqueue(ev conntrack.Event) bool {
	s.r.ingestMu.Lock()
	defer s.r.ingestMu.Unlock()
	if s.r.connectionInput.Load() == nil && s.r.excludedSessionRecord(ev.Record) {
		if _, err := s.r.Store.ResolveIdentity(ev.Record.Identity); err != nil {
			return true
		}
	}
	select {
	case s.r.queue <- ev:
		s.r.accepted++
		s.r.queueHighWater.Store(max(s.r.queueHighWater.Load(), uint64(len(s.r.queue))))
		return true
	default:
		s.r.queueDrops.Add(1)
		s.r.trackingDrops.Add(1)
		s.r.lossVersion.Add(1)
		s.r.setDegraded(errors.New("conntrack event queue full"))
		s.r.wakeResync()
		return false
	}
}
func (s runtimeSink) ReportLoss(loss conntrack.Loss) {
	if loss.QueueRejected {
		return // TryEnqueue already counted this gap at the rejection site.
	}
	s.r.ingestMu.Lock()
	s.r.lossVersion.Add(1)
	s.r.ingestMu.Unlock()
	s.r.mu.Lock()
	s.r.degraded = true
	s.r.lastError = loss.Reason
	if loss.Fatal {
		s.r.eventSourceFailed = true
	}
	s.r.mu.Unlock()
	s.r.trackingDrops.Add(loss.Count)
	s.r.netlinkLoss.Add(loss.Count)
	s.r.wakeResync()
}

func (r *Runtime) Start(ctx context.Context) error {
	if r == nil || r.Source == nil {
		return errors.New("M2 runtime conntrack source is not configured")
	}
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	r.started = true
	r.workers.Add(1)
	defer r.workers.Done()
	r.eventSourceFailed = false
	r.resyncing = true // initial snapshot is itself a resync cutover
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.runCtx = runCtx
	r.mu.Unlock()
	if err := r.Source.Subscribe(runCtx, runtimeSink{r: r}); err != nil {
		r.setDegraded(err)
		r.mu.Lock()
		r.started = false
		r.resyncing = false
		r.runCtx = nil
		r.cancel = nil
		r.mu.Unlock()
		cancel()
		return err
	}
	r.startWorker(func() { r.consume(runCtx) })
	r.startWorker(func() { r.sessionUpdateLoop(runCtx) })
	r.startCounterWorkers(runCtx)
	if metrics, ok := r.Source.(conntrack.KernelMetricsSource); ok {
		r.startWorker(func() { r.sampleKernelMetrics(runCtx, metrics) })
	}
	complete := r.resync(r.Source, runCtx)
	r.startWorker(func() { r.periodicResync(runCtx, complete) })
	r.startWorker(func() { r.verifyExpiryLoop(runCtx) })
	return nil
}

// verifyExpiryLoop probes only a bounded number of due flows at a bounded
// rate. Conntrack calls run outside the store and apply locks. An estimated
// timeout is never itself a reason to close a live session.
func (r *Runtime) verifyExpiryLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	jobs := make(chan func(), 32)
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				job()
			}
		}()
	}
	defer func() { close(jobs); workers.Wait() }()
	var inFlight sync.WaitGroup
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			inFlight.Wait()
			if ctx.Err() != nil {
				return
			}
			r.Store.PruneClosed(now)
			expired, backlog, oldest := r.Store.ExpiredCandidates(now, 32)
			r.expiryBacklog.Store(uint64(backlog))
			r.expiryOldest.Store(uint64(oldest / time.Second))
			r.missingMu.Lock()
			limit := min(len(r.missing), max(16, 32-len(expired)))
			missing := append([]session.ObservationToken(nil), r.missing[:limit]...)
			for _, token := range missing {
				r.missingProbes[token.Identity] = now
			}
			r.missing = r.missing[limit:]
			loss, generation, topology := r.missingLoss, r.missingGeneration, r.missingTopology
			r.missingMu.Unlock()
			submit := func(job func()) {
				inFlight.Add(1)
				jobs <- func() { defer inFlight.Done(); job() }
			}
			for _, token := range missing {
				submit(func() { r.verifyMissing(ctx, token, loss, generation, topology) })
			}
			expiryBudget := 32 - limit
			for _, candidate := range expired {
				if expiryBudget == 0 {
					break
				}
				duplicate := false
				for _, token := range missing {
					if token.ID == candidate.SessionID {
						duplicate = true
						break
					}
				}
				if !duplicate {
					submit(func() { r.verifyExpiredCandidate(ctx, candidate) })
					expiryBudget--
				}
			}
		}
	}
}

func (r *Runtime) verifyMissing(parent context.Context, token session.ObservationToken, loss, generation, topology uint64) {
	currentGeneration, currentTopology := r.resyncVersion()
	if !r.Store.ObservationCurrent(token) || r.lossVersion.Load() != loss || currentGeneration != generation || currentTopology != topology {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 1500*time.Millisecond)
	defer cancel()
	r.getChecks.Add(1)
	record, err := r.Source.Get(ctx, conntrack.Identity(token.Identity))
	if parent.Err() != nil {
		return
	}
	_ = r.runResyncCommand(parent, func() {
		currentGeneration, currentTopology := r.resyncVersion()
		if r.lossVersion.Load() != loss || currentGeneration != generation || currentTopology != topology || !r.Store.ObservationCurrent(token) {
			return
		}
		now := time.Now().UTC()
		switch {
		case errors.Is(err, conntrack.ErrFlowNotFound):
			r.ingestMu.Lock()
			if r.lossVersion.Load() != loss {
				r.ingestMu.Unlock()
				return
			}
			closed, ok := r.Store.ConfirmMissing(token, now)
			r.ingestMu.Unlock()
			r.publishConnectionInput(ConnectionObservation{Kind: "VERIFIED_ABSENT", Record: conntrack.Record{Identity: token.Identity, OriginalTuple: token.Identity.Original}})
			if r.activeResync != nil {
				r.activeResync.touch(token.Identity)
			}
			if ok {
				r.releaseClosedSession(closed, "verified missing after conntrack resync")
			}
		case err == nil && exactObservation(token.Identity, record):
			r.publishConnectionInput(ConnectionObservation{Kind: "VERIFIED_PRESENT", Record: record})
			if r.activeResync != nil {
				r.activeResync.touch(record.Identity)
			}
			r.Store.ObserveRetirement(domain.ConntrackIdentity(record.Identity))
			if token.ID != "" {
				r.applyRecord(record, now, conntrack.EventUpdate, false)
			}
		default:
			r.getUnavailable.Add(1)
			status, reason := domain.TrackingStale, "conntrack resync verification unavailable"
			if err == nil || errors.Is(err, conntrack.ErrAmbiguousIdentity) {
				status, reason = domain.TrackingAmbiguous, "conntrack resync verification found conflicting identity"
			}
			r.Store.MarkObservationUnverified(token, status, reason)
		}
	})
}

func exactObservation(identity domain.ConntrackIdentity, record conntrack.Record) bool {
	return record.Identity.BootID == identity.BootID && record.Identity.NetworkNS == identity.NetworkNS &&
		record.Identity.Zone == identity.Zone && record.Identity.Family == identity.Family &&
		record.Identity.Original == identity.Original &&
		(identity.ID == 0 || record.Presence.ID && record.Identity.ID == identity.ID) &&
		(identity.KernelStart == 0 || record.Presence.Timestamp && record.Identity.KernelStart == identity.KernelStart)
}

func (r *Runtime) verifyExpiredCandidate(parent context.Context, candidate domain.RuntimeSession) {
	if r.Source == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 1500*time.Millisecond)
	defer cancel()
	r.getChecks.Add(1)
	record, err := r.Source.Get(ctx, conntrack.Identity{
		BootID: candidate.Identity.BootID, NetworkNS: candidate.Identity.NetworkNS,
		Zone: candidate.Identity.Zone, Family: candidate.Identity.Family,
		ID: candidate.Identity.ID, KernelStart: candidate.Identity.KernelStart,
		Original: candidate.Identity.Original,
	})
	if parent.Err() != nil {
		return
	}
	if err == nil && (record.Identity.Zone != candidate.Identity.Zone ||
		record.Identity.Family != candidate.Identity.Family ||
		record.Identity.Original != candidate.Identity.Original ||
		candidate.Identity.ID != 0 && record.Identity.ID != candidate.Identity.ID ||
		candidate.Identity.KernelStart != 0 && record.Identity.KernelStart != candidate.Identity.KernelStart ||
		candidate.Identity.BootID != "" && record.Identity.BootID != candidate.Identity.BootID ||
		candidate.Identity.NetworkNS != "" && record.Identity.NetworkNS != candidate.Identity.NetworkNS) {
		err = conntrack.ErrAmbiguousIdentity
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	now := time.Now().UTC()
	if !r.Store.ExpiryCandidateCurrent(candidate, now) {
		return
	}
	switch {
	case err == nil && record.Presence.Timeout && record.Timeout > 0:
		r.publishConnectionInput(ConnectionObservation{Kind: "VERIFIED_PRESENT", Record: record})
		if r.activeResync != nil {
			r.activeResync.touch(record.Identity)
		}
		r.applyRecord(record, now, conntrack.EventUpdate, false)
	case errors.Is(err, conntrack.ErrFlowNotFound):
		if closed, ok := r.Store.CloseVerifiedExpired(candidate, now); ok {
			r.publishConnectionInput(ConnectionObservation{Kind: "VERIFIED_ABSENT", Record: conntrack.Record{Identity: candidate.Identity, OriginalTuple: candidate.Identity.Original}})
			if r.activeResync != nil {
				r.activeResync.touch(candidate.Identity)
			}
			r.releaseClosedSession(closed, "verified conntrack expiry")
		}
	default:
		r.getUnavailable.Add(1)
		reason := "conntrack expiry verification unavailable"
		if err == nil {
			reason = "conntrack Get omitted remaining timeout"
		}
		r.Store.DeferExpired(candidate, now, reason)
		r.setDegraded(errors.New(reason))
	}
}

func (r *Runtime) applyEvent(ev conntrack.Event) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	if r.activeResync != nil {
		r.activeResync.touch(ev.Record.Identity)
	}
	r.publishConnectionInput(ConnectionObservation{Kind: "EVENT", EventKind: ev.Kind, Record: ev.Record})
	if r.excludedSessionRecord(ev.Record) {
		r.Store.ForgetTelemetry(ev.Record.Identity)
		return
	}
	if ev.Kind == conntrack.EventDestroy {
		if closed, ok := r.Store.CloseFromDestroy(ev.Record, eventTime(ev.Received)); ok {
			r.releaseClosedSession(closed, "conntrack destroy")
		}
		return
	}
	// LastObservedAt is a local cutover marker, not a kernel timestamp. An
	// event replayed after a dump must survive the missing-session sweep even
	// when its source-provided Received field is delayed or synthetic.
	r.applyRecord(ev.Record, time.Now().UTC(), ev.Kind, true)
}

func (r *Runtime) releaseClosedSession(value domain.RuntimeSession, reason string) {
	r.mu.RLock()
	guards := r.guards
	r.mu.RUnlock()
	r.mu.Lock()
	_, trackedRevoked := r.revoked[value.SessionID]
	delete(r.revoked, value.SessionID)
	r.mu.Unlock()
	if guards != nil && (value.Revoked || trackedRevoked) {
		r.guardMu.Lock()
		if !r.Store.HasActiveRevokedConntrackID(value.Identity.ID) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = guards.ReleaseSession(ctx, value)
			cancel()
		}
		r.guardMu.Unlock()
	}
	r.closed.Add(1)
	r.publishConnection(value, domain.EventSessionClosed, reason)
	r.mu.RLock()
	inspectionRuntime := r.inspection
	r.mu.RUnlock()
	if inspectionRuntime != nil {
		inspectionRuntime.OnSessionClosed(value)
	}
}

func (r *Runtime) SetInspectionRuntime(value *InspectionRuntime) {
	r.mu.Lock()
	if value == nil {
		r.Store.SetInspectionHistoryLimits(0, 0)
	} else {
		r.Store.SetInspectionHistoryLimits(value.recentSessions, value.recentSessionTTL)
	}
	r.inspection = value
	r.mu.Unlock()
}
func (r *Runtime) InspectionRuntime() *InspectionRuntime {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.inspection
}

func (r *Runtime) SetGuardEnforcer(guards GuardEnforcer) {
	r.mu.Lock()
	r.guards = guards
	r.mu.Unlock()
}

func eventTime(value time.Time) time.Time {
	if value.IsZero() {
		return time.Now().UTC()
	}
	return value.UTC()
}

func (r *Runtime) applyRecord(record conntrack.Record, now time.Time, kind conntrack.EventKind, publishUpdate bool) {
	if r.excludedSessionRecord(record) {
		r.Store.ForgetTelemetry(record.Identity)
		return
	}
	if r.retireClosingInput(record, now) {
		return
	}
	v, created, changes, err := r.Store.ApplyObservation(record, now)
	if err != nil {
		if errors.Is(err, session.ErrTelemetryRetired) {
			return
		}
		if errors.Is(err, session.ErrStaleEvent) {
			r.trackingDrops.Add(1)
			return
		}
		if errors.Is(err, session.ErrRuntimeCapacity) {
			return // Reported separately from lost conntrack observations.
		}
		r.setDegraded(err)
		return
	}
	changed, structural := changes.Changed, changes.Structural
	r.mu.RLock()
	program, hostGeneration := r.program, r.hostAddressGeneration
	r.mu.RUnlock()
	if structural || v.PolicyGeneration != program.Generation || v.HostAddressGeneration != hostGeneration {
		if !structural {
			current, ok := r.Store.Get(v.SessionID)
			if !ok {
				return
			}
			v = current
		}
		source, destination, kind := r.sessionMetadata(program, v)
		if enriched, err := r.Store.Classify(v.SessionID, source, destination, hostGeneration, kind); err == nil {
			classificationChanged := enriched.SourceZone != v.SourceZone || enriched.DestinationZone != v.DestinationZone || enriched.ConnectionType != v.ConnectionType
			if classificationChanged || changes.PolicyDestination {
				structural, changed = true, true
				if !created && v.CacheState == domain.CacheCached {
					if invalidated, err := r.Store.Invalidate(v.SessionID, program.Generation, "flow classification changed", now); err == nil {
						enriched = invalidated
					}
				}
			}
			v = enriched
		}
	}
	if created {
		r.created.Add(1)
	} else if publishUpdate && changed {
		r.updated.Add(1)
		// The canonical session is already updated. Counter/state refreshes do
		// not need a retained notification; clients read the current snapshot.
	}
	// A repeated snapshot is observation, not a retry trigger for an
	// invalidated or unavailable decision. A live event may retry it.
	if structural || v.PolicyGeneration != r.CurrentGeneration() ||
		publishUpdate && v.CacheState != domain.CacheCached {
		r.evaluateObserved(v)
	}
	if created {
		// The policy is known only after evaluation. Logging flags control
		// notifications, not whether the canonical session is created.
		if current, ok := r.Store.Get(v.SessionID); ok {
			r.publishConnection(current, domain.EventSessionCreated, "")
		}
	}
	r.mu.RLock()
	inspectionRuntime := r.inspection
	r.mu.RUnlock()
	if inspectionRuntime != nil && structural {
		inspectionRuntime.OnSessionChanged(v)
	}
}

// evaluateObserved records the connectivity decision associated with a
// kernel-observed session. Local INPUT/OUTPUT traffic is tracked for
// diagnostics but is outside the forward policy path, so it must remain
// explicitly unavailable instead of receiving the default forward verdict.
func (r *Runtime) evaluateObserved(value domain.RuntimeSession) {
	if value.SourceZone == connectivity.ZoneLocal || value.DestinationZone == connectivity.ZoneLocal {
		generation := r.CurrentGeneration()
		_, _ = r.Store.MarkEvaluationUnavailable(value.SessionID, generation, "local traffic is outside the M2 forward-policy path")
		return
	}
	if _, err := r.Evaluate(value.SessionID); err != nil && !errors.Is(err, session.ErrSessionMissing) && !errors.Is(err, session.ErrStaleDecision) {
		r.trackingDrops.Add(1)
		r.setDegraded(err)
	}
}

func (r *Runtime) setDegraded(err error) {
	r.mu.Lock()
	r.degraded = true
	r.lastError = err.Error()
	r.mu.Unlock()
}
func (r *Runtime) publish(ev domain.RuntimeEvent) { r.Events.Publish(ev) }
func (r *Runtime) CurrentProgram() connectivity.Program {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.program.Clone()
}

func (r *Runtime) inspectionSelection(view connectivity.View) connectivity.InspectionSelection {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return connectivity.SelectInspection(r.program, view)
}

func (r *Runtime) CurrentGeneration() uint64 { r.mu.RLock(); defer r.mu.RUnlock(); return r.generation }

func (r *Runtime) Activate(program connectivity.Program, generation uint64, reason string) error {
	inspectionRuntime := r.InspectionRuntime()
	if inspectionRuntime != nil {
		inspectionRuntime.BeginActivation()
	}
	changed, err := r.activateWhileInspectionPaused(program, generation, reason)
	if inspectionRuntime != nil {
		inspectionRuntime.EndActivation()
		for _, value := range changed {
			inspectionRuntime.OnSessionChanged(value)
		}
	}
	return err
}

// activateWhileInspectionPaused publishes a new connectivity generation while
// the caller owns the current inspection runtime's activation gate. The
// management activation path uses this form so the same gate spans Linux
// network/nft mutation and the in-memory generation cutover. Conntrack event
// ingestion remains independent and may queue while the short cutover runs.
func (r *Runtime) activateWhileInspectionPaused(program connectivity.Program, generation uint64, reason string) ([]domain.RuntimeSession, error) {
	if generation == 0 {
		return nil, errors.New("policy generation must be non-zero")
	}
	r.mu.Lock()
	if generation <= r.generation {
		r.mu.Unlock()
		return nil, errors.New("policy generation must increase")
	}
	r.program = program
	r.program.Generation = generation
	r.generation = generation
	r.mu.Unlock()
	changed := make([]domain.RuntimeSession, 0)
	for _, current := range r.Store.List() {
		if current.Revoked {
			continue
		}
		sourceZone, destinationZone, connectionType := r.sessionMetadata(program, current)
		if enriched, enrichErr := r.Store.SetZones(current.SessionID, sourceZone, destinationZone, connectionType); enrichErr == nil {
			current = enriched
		}
		if v, err := r.Store.Invalidate(current.SessionID, generation, reason, time.Now().UTC()); err == nil {
			if v.ConnectionType == domain.ConnectionForward {
				r.publish(domain.RuntimeEvent{Kind: domain.EventSessionInvalidated, SessionID: current.SessionID, Generation: generation, Revision: v.Revision, Reason: reason})
			}
			if current.SourceZone == connectivity.ZoneLocal || current.DestinationZone == connectivity.ZoneLocal {
				r.evaluateObserved(v)
			}
			changed = append(changed, v)
		}
	}
	return changed, nil
}

func inferSessionZones(program connectivity.Program, value domain.RuntimeSession) (string, string) {
	policyTuple := policyTupleForSession(value)
	sourceZone, destinationZone := program.InferZones(policyTuple)
	// Conntrack reports the original direction and the reply direction, but it
	// does not reliably expose ingress/egress interface names. For DNAT, the
	// original destination is the public/VIP address while the post-translation
	// destination identifies the actual destination zone. Keep the source from
	// the original tuple and use the translated destination only when the
	// adapter has evidence that DNAT occurred.
	if value.NAT.DNAT && value.TranslatedTuple != nil {
		if inferred := program.InferAddressZone(value.TranslatedTuple.DstIP); inferred != "" {
			destinationZone = inferred
		}
	}
	if sourceZone == "" {
		sourceZone = connectivity.ZoneUnknown
	}
	if destinationZone == "" {
		destinationZone = connectivity.ZoneUnknown
	}
	return sourceZone, destinationZone
}

// policyTupleForSession mirrors the tuple seen by the nft forward filter:
// SNAT has not happened yet, while DNAT has already changed the destination.
// Keeping this normalization in the runtime evaluator prevents a DNAT rule
// from matching the public VIP/port while the kernel evaluates the DMZ
// address/port.
func policyTupleForSession(value domain.RuntimeSession) domain.Tuple {
	if !value.NAT.DNAT || value.TranslatedTuple == nil {
		return value.OriginalTuple
	}
	translated := *value.TranslatedTuple
	translated.SrcIP = value.OriginalTuple.SrcIP
	translated.SrcPort = value.OriginalTuple.SrcPort
	return translated
}

func (r *Runtime) Evaluate(sessionID string) (domain.PolicyDecision, error) {
	return r.evaluate(sessionID, 0)
}

func (r *Runtime) evaluate(sessionID string, retry int) (domain.PolicyDecision, error) {
	v, ok := r.Store.Get(sessionID)
	if !ok {
		return domain.PolicyDecision{}, session.ErrSessionMissing
	}
	r.mu.RLock()
	program, generation := r.program, r.generation
	_, blocked := r.blocks[v.OriginalTuple.SrcIP.String()]
	_, revoked := r.revoked[sessionID]
	degraded := r.degraded
	r.mu.RUnlock()
	if blocked {
		d := domain.PolicyDecision{Action: domain.DecisionDrop, Scope: "SOURCE", ConfigVersion: generation, Reason: "temporary block overrides cached allow"}
		updated, err := r.Store.SetDecision(sessionID, generation, d.Action, "", d.Reason)
		if err != nil {
			return d, err
		}
		r.publishDecision(v, updated)
		return d, nil
	}
	if revoked {
		return domain.PolicyDecision{Action: domain.DecisionDrop, Scope: "SESSION", ConfigVersion: generation, Reason: "session revoked"}, nil
	}
	if v.CacheState == domain.CacheCached && v.PolicyGeneration == generation && !degraded && !v.Revoked {
		r.mu.RLock()
		generationStillCurrent := r.generation == generation
		r.mu.RUnlock()
		if !generationStillCurrent && retry < 2 {
			return r.evaluate(sessionID, retry+1)
		}
		return domain.PolicyDecision{Action: v.Decision, Scope: "SESSION", PolicyID: v.MatchedPolicyID, ConfigVersion: generation, Reason: "cached decision"}, nil
	}
	view := connectivity.ViewFromTuple(policyTupleForSession(v), v.SourceZone, v.DestinationZone)
	match := program.Evaluate(view)
	decision := domain.PolicyDecision{Action: match.Action, Scope: "SESSION", PolicyID: match.PolicyID, ConfigVersion: generation, Reason: match.Reason}
	updated, err := r.Store.SetDecisionIfCurrent(sessionID, v.Revision, generation, decision.Action, decision.PolicyID, decision.Reason)
	if err != nil {
		if errors.Is(err, session.ErrStaleDecision) && retry < 2 {
			return r.evaluate(sessionID, retry+1)
		}
		return decision, err
	}
	r.publishDecision(v, updated)
	return decision, nil
}

func (r *Runtime) Invalidate(id, reason string) error {
	generation := r.CurrentGeneration()
	v, err := r.Store.Invalidate(id, generation, reason, time.Now().UTC())
	if err == nil {
		r.publish(domain.RuntimeEvent{Kind: domain.EventSessionInvalidated, SessionID: id, Generation: generation, Revision: v.Revision, Reason: reason})
	}
	return err
}

func (r *Runtime) InvalidateAll(reason string) error {
	var first error
	for _, current := range r.Store.List() {
		if err := r.Invalidate(current.SessionID, reason); err != nil && first == nil {
			first = err
		}
	}
	return first
}
func (r *Runtime) Revoke(id, reason string) error {
	return r.RevokeContext(context.Background(), id, reason)
}

func (r *Runtime) RevokeContext(ctx context.Context, id, reason string) error {
	v, ok := r.Store.Get(id)
	if !ok {
		return session.ErrSessionMissing
	}
	r.guardMu.Lock()
	defer r.guardMu.Unlock()
	r.mu.RLock()
	guards := r.guards
	r.mu.RUnlock()
	if guards != nil {
		if err := guards.RevokeSession(ctx, v); err != nil {
			return err
		}
	}
	r.mu.Lock()
	if r.maxRevoked <= 0 {
		r.maxRevoked = 10000
	}
	var evicted *domain.RuntimeSession
	if len(r.revoked) >= r.maxRevoked {
		for revokedID, old := range r.revoked {
			delete(r.revoked, revokedID)
			copy := old.Clone()
			evicted = &copy
			break
		}
	}
	r.revoked[id] = v
	guards = r.guards
	r.mu.Unlock()
	if evicted != nil && guards != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = guards.ReleaseSession(cleanupCtx, *evicted)
		cancel()
	}
	currentGeneration := r.CurrentGeneration()
	if _, err := r.Store.MarkRevoked(id, currentGeneration, reason); err != nil {
		r.mu.Lock()
		delete(r.revoked, id)
		r.mu.Unlock()
		if guards != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = guards.ReleaseSession(cleanupCtx, v)
			cancel()
		}
		return err
	}
	r.publish(domain.RuntimeEvent{Kind: domain.EventSessionInvalidated, SessionID: v.SessionID, Generation: currentGeneration, Reason: reason})
	r.publish(domain.RuntimeEvent{Kind: domain.EventDecisionChanged, SessionID: v.SessionID, Generation: currentGeneration, Reason: "revoked"})
	return nil
}
func (r *Runtime) AddTemporaryBlock(block domain.TemporaryBlock) error {
	return r.AddTemporaryBlockContext(context.Background(), block)
}

func (r *Runtime) AddTemporaryBlockContext(ctx context.Context, block domain.TemporaryBlock) error {
	if strings.TrimSpace(block.Indicator) == "" {
		return errors.New("block indicator is required")
	}
	address, err := netip.ParseAddr(strings.TrimSpace(block.Indicator))
	if err != nil || !address.Is4() {
		return errors.New("temporary block indicator must be an IPv4 address")
	}
	block.Indicator = address.String()
	if block.ExpiresAt.IsZero() {
		block.ExpiresAt = time.Now().Add(5 * time.Minute)
	}
	if !block.ExpiresAt.After(time.Now()) {
		return errors.New("temporary block is already expired")
	}
	r.mu.Lock()
	if _, exists := r.blocks[block.Indicator]; !exists && len(r.blocks) >= 10000 {
		r.mu.Unlock()
		return errors.New("temporary block capacity reached")
	}
	r.blocks[block.Indicator] = block
	guards := r.guards
	r.mu.Unlock()
	if guards != nil {
		if err := guards.AddSourceBlock(ctx, block.Indicator, block.ExpiresAt); err != nil {
			r.mu.Lock()
			if current, exists := r.blocks[block.Indicator]; exists && current.ID == block.ID && current.ExpiresAt.Equal(block.ExpiresAt) {
				delete(r.blocks, block.Indicator)
			}
			r.mu.Unlock()
			return err
		}
	}
	for _, current := range r.Store.List() {
		if strings.EqualFold(current.OriginalTuple.SrcIP.String(), block.Indicator) {
			if err := r.Invalidate(current.SessionID, "temporary block"); err == nil {
				r.evaluateObserved(current)
			}
		}
	}
	return nil
}
func (r *Runtime) RemoveTemporaryBlock(indicator string) {
	_ = r.RemoveTemporaryBlockContext(context.Background(), indicator)
}

func (r *Runtime) RemoveTemporaryBlockContext(ctx context.Context, indicator string) error {
	if address, err := netip.ParseAddr(strings.TrimSpace(indicator)); err == nil && address.Is4() {
		indicator = address.String()
	}
	r.mu.RLock()
	guards := r.guards
	key := indicator
	if _, ok := r.blocks[indicator]; !ok {
		for candidate, value := range r.blocks {
			if value.ID == indicator {
				key = candidate
				break
			}
		}
	}
	r.mu.RUnlock()
	if guards != nil {
		if err := guards.RemoveSourceBlock(ctx, key); err != nil {
			return err
		}
	}
	r.mu.Lock()
	delete(r.blocks, key)
	r.mu.Unlock()
	r.reevaluateSource(key, "temporary block removed")
	return nil
}
func (r *Runtime) SweepBlocks(now time.Time) {
	r.mu.Lock()
	guards := r.guards
	expired := make([]string, 0)
	for k, v := range r.blocks {
		if !v.ExpiresAt.After(now) {
			delete(r.blocks, k)
			expired = append(expired, k)
		}
	}
	r.mu.Unlock()
	if guards != nil {
		for _, indicator := range expired {
			_ = guards.RemoveSourceBlock(context.Background(), indicator)
		}
	}
	for _, indicator := range expired {
		r.reevaluateSource(indicator, "temporary block expired")
	}
}

func (r *Runtime) reevaluateSource(indicator, reason string) {
	for _, current := range r.Store.List() {
		if current.Revoked {
			continue
		}
		if !strings.EqualFold(current.OriginalTuple.SrcIP.String(), indicator) {
			continue
		}
		if err := r.Invalidate(current.SessionID, reason); err == nil {
			r.evaluateObserved(current)
		}
	}
}
func (r *Runtime) Blocks() []domain.TemporaryBlock {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.TemporaryBlock, 0, len(r.blocks))
	now := time.Now()
	for _, block := range r.blocks {
		if block.ExpiresAt.After(now) {
			out = append(out, block)
		}
	}
	return out
}
func (r *Runtime) Stats() session.RuntimeStats {
	stats := r.Store.Stats()
	stats.EventDrops += r.Events.Dropped() + r.queueDrops.Load()
	stats.TrackingDrops += r.trackingDrops.Load()
	stats.Created = r.created.Load()
	stats.Closed = r.closed.Load()
	stats.Resyncs = r.resyncs.Load()
	stats.DumpIncomplete = r.dumpIncomplete.Load()
	stats.LastDumpBytes = r.lastDumpBytes.Load()
	stats.LastDumpMillis = r.lastDumpMillis.Load()
	stats.GetChecks = r.getChecks.Load()
	stats.GetUnavailable = r.getUnavailable.Load()
	stats.ExpiryBacklog = r.expiryBacklog.Load()
	stats.ExpiryOldestSeconds = r.expiryOldest.Load()
	return stats
}
func (r *Runtime) Health() (bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.Source == nil {
		return false, "conntrack source unavailable"
	}
	if !r.started {
		return false, "conntrack runtime not started"
	}
	return !r.degraded, r.lastError
}
func (r *Runtime) startWorker(run func()) {
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		run()
	}()
}

func (r *Runtime) Stop() error {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	r.started = false
	r.runCtx = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if r.Source != nil {
		err = r.Source.Close()
	}
	r.workers.Wait()
	return err
}
