package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/session"
)

// RuntimeServiceAdapter is the narrow management surface exposed by the
// privileged engine IPC server. It contains no HTTP or authentication logic.
// Apply is supplied by the engine command and is the only path that mutates
// Linux dataplane state.
type RuntimeServiceAdapter struct {
	webActivation *WebActivation
	Runtime       *Runtime
	Gate          *GateService
	Config        *config.Manager
	// Optional cached M5 read surface. This alone does not authorize activation.
	NetworkServices NetworkServicesRuntimeReader
	// CacheOptions reads the generation and mark layout of the applied ruleset.
	CacheOptions func() (dataplane.M2CompileOptions, uint64)
	Apply        func(context.Context, domain.Config) error
	// ApplyGeneration is the M3-aware privileged path.  The exact generation
	// is required so compensation cannot compile an old Config using a target
	// generation.  Apply remains for M1/M2 compatibility tests.
	ApplyGeneration func(context.Context, domain.Config, uint64) error
	Rollback        func(context.Context, domain.Config) error
	// BeforeActivate validates installed immutable sensor artifacts/capability
	// metadata before the dataplane is mutated.
	BeforeActivate func(context.Context, domain.Config, uint64) error
	// FinalizeActivation removes the outer dataplane journal only after Running,
	// the in-memory generation and inspection lifecycle all match.
	FinalizeActivation func(context.Context, domain.Config, uint64) error
	// AfterActivate owns process-local inspection lifecycle changes. Dataplane
	// activation and the Runtime generation are already committed when called.
	// Returning an error triggers the same newer-generation restoration path.
	AfterActivate func(context.Context, domain.Config, uint64) error
	// InspectionQueueStatus is supplied by the privileged process which owns
	// the nft lease manager. It must be a quick, read-only snapshot function.
	InspectionQueueStatus func() domain.InspectionQueueStatus
	applyMu               sync.Mutex
	mu                    sync.Mutex
	receipts              map[string]domain.ConfigVersion
	routing               *NetworkServicesCoordinator
	admission             *AdmissionRuntime
}

func NewRuntimeServiceAdapter(runtime *Runtime, manager *config.Manager, apply func(context.Context, domain.Config) error) *RuntimeServiceAdapter {
	return &RuntimeServiceAdapter{Runtime: runtime, Config: manager, Apply: apply, receipts: map[string]domain.ConfigVersion{}}
}

func (s *RuntimeServiceAdapter) applyConfig(ctx context.Context, value domain.Config, generation uint64) error {
	if s.routing != nil {
		return s.routing.Apply(ctx, value, generation)
	}
	if s.ApplyGeneration != nil {
		return s.ApplyGeneration(ctx, value, generation)
	}
	if s.Apply != nil {
		return s.Apply(ctx, value)
	}
	return errors.New("privileged activation unavailable")
}

func (s *RuntimeServiceAdapter) finalizeConfig(ctx context.Context, value domain.Config, generation uint64) error {
	finalize := s.FinalizeActivation
	if s.routing != nil {
		finalize = s.routing.Finalize
	}
	if finalize == nil {
		if domain.RequiresWebRuntime(value) {
			return domain.ErrWebUnavailable
		}
		return nil
	}
	if domain.RequiresWebRuntime(value) {
		if s.webActivation == nil {
			return domain.ErrWebUnavailable
		}
		if err := s.Gate.FinalizeWebGeneration(ctx, value, generation, s.webActivation.deployment.StateDir, finalize); err != nil {
			return err
		}
	} else if err := finalize(ctx, value, generation); err != nil {
		return err
	}
	if s.webActivation != nil {
		return s.webActivation.Finish(value, generation)
	}
	return nil
}

// pauseInspection serializes dynamic M3 set updates with the complete
// configuration activation. The returned runtime is the exact coordinator
// whose gate was acquired; callers must pass it to resumeInspection even when
// activation fails.
func (s *RuntimeServiceAdapter) pauseInspection() *InspectionRuntime {
	if s.Runtime == nil {
		return nil
	}
	current := s.Runtime.InspectionRuntime()
	if current != nil {
		current.BeginActivation()
	}
	return current
}

func (s *RuntimeServiceAdapter) resumeInspection(current *InspectionRuntime, changed []domain.RuntimeSession) {
	if current == nil {
		return
	}
	current.EndActivation()
	for _, value := range changed {
		current.OnSessionChanged(value)
	}
}

// restoreAfterActivationFailure returns the manager, Linux dataplane and
// in-memory runtime to the previous known-good configuration through a newer
// monotonic generation. The caller must already hold current's gate.
func (s *RuntimeServiceAdapter) restoreAfterActivationFailure(author, comment string) (domain.ConfigVersion, []domain.RuntimeSession, error) {
	restoreCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if s.routing != nil || s.webActivation != nil {
		target, ok := s.Config.RollbackTarget()
		generation := s.Config.Version().Version
		if !ok || generation == ^uint64(0) {
			return s.Config.Version(), nil, errors.New("M5_RECOVERY_REQUIRED: no bounded restoration target")
		}
		if err := s.prepareConfig(restoreCtx, target, generation+1, true); err != nil {
			return s.Config.Version(), nil, err
		}
	}
	restored, restoreErr := s.Config.RollbackWithGeneration(restoreCtx, author, comment, s.applyConfig)
	if restoreErr != nil || s.Runtime == nil {
		return restored, nil, restoreErr
	}
	program, compileErr := s.compileProgram(s.Config.Running(), restored.Version)
	if compileErr != nil {
		return restored, nil, compileErr
	}
	changed, activateErr := s.Runtime.activateWhileInspectionPaused(program, restored.Version, comment)
	return restored, changed, activateErr
}

func (s *RuntimeServiceAdapter) finishRestoredActivation(restored domain.ConfigVersion, lifecycle bool) error {
	if lifecycle && s.AfterActivate != nil {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.AfterActivate(restoreCtx, s.Config.Running(), restored.Version)
		cancel()
		if err != nil {
			return fmt.Errorf("restore inspection runtime lifecycle: %w", err)
		}
	}
	finalizeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err := s.finalizeConfig(finalizeCtx, s.Config.Running(), restored.Version)
	cancel()
	if err != nil {
		return fmt.Errorf("finalize restored activation: %w", err)
	}
	return nil
}

// recoverPublishedFailure is used after Running has already advanced.  The
// compensation is itself a normal rollback and therefore receives a newer
// monotonic generation and a fresh receipt/journal lifecycle.
func (s *RuntimeServiceAdapter) recoverPublishedFailure(author, comment string, cause error) (domain.ConfigVersion, error) {
	restoreInspection := s.pauseInspection()
	restored, restoredChanged, restoreErr := s.restoreAfterActivationFailure(author, comment)
	s.resumeInspection(restoreInspection, restoredChanged)
	if restoreErr == nil {
		restoreErr = s.finishRestoredActivation(restored, true)
	}
	return restored, errors.Join(cause, restoreErr)
}

func (s *RuntimeServiceAdapter) GetRunningConfig(context.Context) (domain.Config, domain.ConfigVersion, error) {
	if s.Config == nil {
		return domain.Config{}, domain.ConfigVersion{}, errors.New("configuration manager unavailable")
	}
	c, version := s.Config.RunningSnapshot()
	return c, version, nil
}

func (s *RuntimeServiceAdapter) CommitConfig(ctx context.Context, desired domain.Config, expected uint64, author, comment, operationID string) (domain.ConfigVersion, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.routing != nil && s.Gate != nil {
		defer s.Gate.CompleteGatePreparation()
	}
	if s.Config == nil || (s.Apply == nil && s.ApplyGeneration == nil) {
		return domain.ConfigVersion{}, errors.New("privileged activation unavailable")
	}
	if err := s.validateRoutingActivation(desired); err != nil {
		return s.Config.Version(), err
	}
	if operationID != "" {
		s.mu.Lock()
		if version, ok := s.receipts[operationID]; ok {
			s.mu.Unlock()
			return version, nil
		}
		s.mu.Unlock()
	}
	if expected != s.Config.Version().Version {
		return s.Config.Version(), fmt.Errorf("config version conflict: expected %d, running %d", expected, s.Config.Version().Version)
	}
	if errs := config.ExactDuplicatePolicyErrorsForConfig(desired); len(errs) > 0 {
		return s.Config.Version(), errors.New(strings.Join(errs, "; "))
	}
	if errs := config.UnreachablePolicyErrorsForConfig(desired); len(errs) > 0 {
		return s.Config.Version(), errors.New(strings.Join(errs, "; "))
	}
	if errs := (config.Validator{}).Validate(desired); len(errs) > 0 {
		return s.Config.Version(), errors.New("invalid candidate: " + strings.Join(errs, "; "))
	}
	if errs := s.Config.SetCandidate(desired); len(errs) > 0 {
		return s.Config.Version(), errors.New("invalid candidate")
	}
	var compiled connectivity.Program
	if s.Runtime != nil {
		if expected == ^uint64(0) {
			return s.Config.Version(), errors.New("policy generation exhausted")
		}
		var compileErr error
		compiled, compileErr = s.compileProgram(desired, expected+1)
		if compileErr != nil {
			return s.Config.Version(), compileErr
		}
	}
	if s.BeforeActivate != nil || s.routing != nil || s.webActivation != nil {
		if expected == ^uint64(0) {
			return s.Config.Version(), errors.New("policy generation exhausted")
		}
		if err := s.prepareConfig(ctx, desired, expected+1, false); err != nil {
			_, recoveryErr := s.recoverUnpublishedWeb()
			return s.Config.Version(), errors.Join(fmt.Errorf("inspection activation preflight: %w", err), recoveryErr)
		}
	}
	inspectionRuntime := s.pauseInspection()
	gateHeld := inspectionRuntime != nil
	defer func() {
		if gateHeld {
			s.resumeInspection(inspectionRuntime, nil)
		}
	}()
	version, err := s.Config.CommitWithGeneration(ctx, author, comment, expected, s.applyConfig)
	if err != nil {
		if handled, restoreErr := s.recoverUnpublishedWeb(); handled {
			return version, errors.Join(err, restoreErr)
		}
		finalizeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		finalizeErr := s.finalizeConfig(finalizeCtx, s.Config.Running(), s.Config.Version().Version)
		cancel()
		return version, errors.Join(err, finalizeErr)
	}
	var changed []domain.RuntimeSession
	if s.Runtime != nil {
		compiled.Generation = version.Version
		var activateErr error
		changed, activateErr = s.Runtime.activateWhileInspectionPaused(compiled, version.Version, "configuration generation changed")
		if activateErr != nil {
			// The dataplane was already activated by CommitWithApply. If the
			// runtime generation cannot be published, restore the previous
			// configuration and make that restoration a newer generation.
			restored, restoredChanged, restoreErr := s.restoreAfterActivationFailure(author, "restore after runtime activation failure")
			if gateHeld {
				s.resumeInspection(inspectionRuntime, restoredChanged)
				gateHeld = false
			}
			if restoreErr == nil {
				restoreErr = s.finishRestoredActivation(restored, domain.RequiresWebRuntime(s.Config.Running()))
			}
			if restoreErr == nil {
				return restored, activateErr
			}
			return version, errors.Join(activateErr, restoreErr)
		}
	}
	if gateHeld {
		s.resumeInspection(inspectionRuntime, changed)
		gateHeld = false
	}
	if s.AfterActivate != nil {
		if hookErr := s.AfterActivate(ctx, s.Config.Running(), version.Version); hookErr != nil {
			restored, recoveryErr := s.recoverPublishedFailure(author, "restore after inspection runtime activation failure", hookErr)
			return restored, recoveryErr
		}
	}
	if finalizeErr := s.finalizeConfig(ctx, s.Config.Running(), version.Version); finalizeErr != nil {
		restored, recoveryErr := s.recoverPublishedFailure(author, "restore after activation finalization failure", fmt.Errorf("finalize activation: %w", finalizeErr))
		return restored, recoveryErr
	}
	if operationID != "" {
		s.mu.Lock()
		if len(s.receipts) >= 1024 {
			for id := range s.receipts {
				delete(s.receipts, id)
				break
			}
		}
		s.receipts[operationID] = version
		s.mu.Unlock()
	}
	return version, nil
}

func (s *RuntimeServiceAdapter) RollbackConfig(ctx context.Context, author, comment, operationID string) (domain.ConfigVersion, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.routing != nil && s.Gate != nil {
		defer s.Gate.CompleteGatePreparation()
	}
	if s.Config == nil || (s.Apply == nil && s.ApplyGeneration == nil) {
		return domain.ConfigVersion{}, errors.New("privileged activation unavailable")
	}
	if target, ok := s.Config.RollbackTarget(); ok {
		if err := s.validateRoutingActivation(target); err != nil {
			return s.Config.Version(), err
		}
	}
	if operationID != "" {
		s.mu.Lock()
		if version, ok := s.receipts[operationID]; ok {
			s.mu.Unlock()
			return version, nil
		}
		s.mu.Unlock()
	}
	inspectionRuntime := s.pauseInspection()
	gateHeld := inspectionRuntime != nil
	defer func() {
		if gateHeld {
			s.resumeInspection(inspectionRuntime, nil)
		}
	}()
	targetGeneration := s.Config.Version().Version + 1
	if s.BeforeActivate != nil || s.routing != nil || s.webActivation != nil {
		if targetGeneration == 0 {
			return s.Config.Version(), errors.New("policy generation exhausted")
		}
		target, ok := s.Config.RollbackTarget()
		if !ok {
			return s.Config.Version(), errors.New("no previous configuration")
		}
		if err := s.prepareConfig(ctx, target, targetGeneration, false); err != nil {
			_, recoveryErr := s.recoverUnpublishedWeb()
			return s.Config.Version(), errors.Join(fmt.Errorf("inspection rollback preflight: %w", err), recoveryErr)
		}
	}
	version, err := s.Config.RollbackWithGeneration(ctx, author, comment, s.applyConfig)
	if err != nil {
		if handled, restoreErr := s.recoverUnpublishedWeb(); handled {
			return version, errors.Join(err, restoreErr)
		}
		finalizeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		finalizeErr := s.finalizeConfig(finalizeCtx, s.Config.Running(), s.Config.Version().Version)
		cancel()
		return version, errors.Join(err, finalizeErr)
	}
	var changed []domain.RuntimeSession
	if s.Runtime != nil {
		program, compileErr := s.compileProgram(s.Config.Running(), version.Version)
		if compileErr != nil {
			restored, restoredChanged, restoreErr := s.restoreAfterActivationFailure(author, "restore after rollback compile failure")
			if gateHeld {
				s.resumeInspection(inspectionRuntime, restoredChanged)
				gateHeld = false
			}
			if restoreErr == nil {
				restoreErr = s.finishRestoredActivation(restored, domain.RequiresWebRuntime(s.Config.Running()))
			}
			if restoreErr == nil {
				return restored, compileErr
			}
			return version, errors.Join(compileErr, restoreErr)
		}
		var activateErr error
		changed, activateErr = s.Runtime.activateWhileInspectionPaused(program, version.Version, "configuration rollback")
		if activateErr != nil {
			// The dataplane is already on the rollback target. Restore the
			// previous running snapshot through a newer generation if the
			// runtime cannot publish the target generation.
			restored, restoredChanged, restoreErr := s.restoreAfterActivationFailure(author, "restore after rollback activation failure")
			if gateHeld {
				s.resumeInspection(inspectionRuntime, restoredChanged)
				gateHeld = false
			}
			if restoreErr == nil {
				restoreErr = s.finishRestoredActivation(restored, domain.RequiresWebRuntime(s.Config.Running()))
			}
			if restoreErr == nil {
				return restored, activateErr
			}
			return version, errors.Join(activateErr, restoreErr)
		}
	}
	if gateHeld {
		s.resumeInspection(inspectionRuntime, changed)
		gateHeld = false
	}
	if s.AfterActivate != nil {
		if hookErr := s.AfterActivate(ctx, s.Config.Running(), version.Version); hookErr != nil {
			restored, recoveryErr := s.recoverPublishedFailure(author, "restore after rollback inspection runtime failure", hookErr)
			return restored, recoveryErr
		}
	}
	if finalizeErr := s.finalizeConfig(ctx, s.Config.Running(), version.Version); finalizeErr != nil {
		restored, recoveryErr := s.recoverPublishedFailure(author, "restore after rollback finalization failure", fmt.Errorf("finalize rollback activation: %w", finalizeErr))
		return restored, recoveryErr
	}
	if operationID != "" {
		s.mu.Lock()
		if len(s.receipts) >= 1024 {
			for id := range s.receipts {
				delete(s.receipts, id)
				break
			}
		}
		s.receipts[operationID] = version
		s.mu.Unlock()
	}
	return version, nil
}

func compileRuntimeProgram(value domain.Config, generation uint64) (connectivity.Program, error) {
	return connectivity.CompileForCapabilities(value, generation, connectivity.Capabilities{Inspection: true, RequestGate: true})
}

func (s *RuntimeServiceAdapter) ListSessions(ctx context.Context, query domain.SessionQuery) (domain.SessionPage, error) {
	if s.Runtime == nil {
		return domain.SessionPage{}, errors.New("runtime unavailable")
	}
	if query.ConnectionType != "" && !query.ConnectionType.Valid() {
		return domain.SessionPage{}, errors.New("invalid connection_type")
	}
	filter := session.SessionFilter{SourceIP: query.SourceIP, DestinationIP: query.DestinationIP, Protocol: query.Protocol, SourceZone: query.SourceZone, DestinationZone: query.DestinationZone, State: query.State, Decision: query.Decision, TupleView: query.TupleView, ConnectionType: query.ConnectionType}
	page := session.Page{Number: query.Page, Size: query.PageSize}
	filter.ExcludeProxyUpstream = true
	if query.View != "" {
		var interfaces []domain.Interface
		if s.Config != nil {
			interfaces = s.Config.Running().Interfaces
		}
		var err error
		filter, err = session.MonitorFilter(filter, interfaces, query.GroupID)
		if err != nil {
			return domain.SessionPage{}, err
		}
	}
	var result domain.SessionPage
	switch query.View {
	case "counts":
		return s.Runtime.Store.MonitorCounts(filter, s.Runtime.CurrentGeneration()), nil
	case "groups":
		result = s.Runtime.Store.QueryGroups(filter, page)
	case "", "flows":
		rows := s.Runtime.Store.Query(filter, page)
		result = domain.SessionPage{View: query.View, Items: rows.Items, Page: rows.Page, PageSize: rows.PageSize, Total: rows.Total, HasMore: rows.HasMore, StoreRevision: rows.StoreRevision, SnapshotTime: rows.SnapshotTime}
	default:
		return domain.SessionPage{}, errors.New("invalid session view")
	}
	s.Runtime.schedulePageCounters(result.Items)
	verify := s.cacheVerifier()
	for i := range result.Items {
		result.Items[i] = verify(result.Items[i])
	}
	s.Gate.enrichApplicationProtocols(result.Items)
	return result, nil
}
func (s *RuntimeServiceAdapter) GetSession(ctx context.Context, id string) (domain.RuntimeSession, error) {
	if s.Runtime == nil {
		return domain.RuntimeSession{}, errors.New("runtime unavailable")
	}
	value, ok := s.Runtime.Store.Get(id)
	if !ok {
		return domain.RuntimeSession{}, session.ErrSessionMissing
	}
	s.Runtime.waitForCounters(ctx, value)
	value, ok = s.Runtime.Store.Get(id)
	if !ok {
		return domain.RuntimeSession{}, session.ErrSessionMissing
	}
	value = s.withKernelCacheVerification(value)
	if s.Gate != nil {
		value.RequestGate = s.Gate.RequestEvidenceForSession(id, 32)
	}
	items := []domain.RuntimeSession{value}
	s.Gate.enrichApplicationProtocols(items)
	value = items[0]
	return value, nil
}

// A mark is verified only when the current kernel ruleset has the same epoch
// and zone pair as the observed flow, and the active policy is an explicit
// scoped ALLOW that can actually install that mark. This is metadata about
// mark provenance, not proof that any particular packet used the cache rule.
func (s *RuntimeServiceAdapter) withKernelCacheVerification(value domain.RuntimeSession) domain.RuntimeSession {
	return s.cacheVerifier()(value)
}

func (s *RuntimeServiceAdapter) cacheVerifier() func(domain.RuntimeSession) domain.RuntimeSession {
	var options dataplane.M2CompileOptions
	var generation uint64
	eligible := make(map[string]connectivity.Rule)
	if s.Runtime != nil && s.CacheOptions != nil {
		options, generation = s.CacheOptions()
		s.Runtime.mu.RLock()
		if generation == s.Runtime.generation {
			for _, rule := range s.Runtime.program.Rules {
				if rule.Enabled && rule.Action == domain.DecisionAllow && len(rule.SourceZones) == 1 && len(rule.DestinationZones) == 1 {
					eligible[rule.ID] = rule
				}
			}
		}
		s.Runtime.mu.RUnlock()
	}
	return func(value domain.RuntimeSession) domain.RuntimeSession {
		value.KernelCacheVerified = false
		if !options.CacheEnabled || options.Epoch == 0 || generation == 0 ||
			value.PolicyGeneration != generation || s.Runtime.CurrentGeneration() != generation ||
			value.CacheState != domain.CacheCached || value.KernelMark == 0 ||
			value.Decision != domain.DecisionAllow || value.EffectiveDecision != domain.DecisionAllow || value.Revoked {
			return value
		}
		rule, ok := eligible[value.MatchedPolicyID]
		if !ok {
			return value
		}
		_, sourceMatches := rule.SourceZones[strings.ToLower(value.SourceZone)]
		_, destinationMatches := rule.DestinationZones[strings.ToLower(value.DestinationZone)]
		src, srcOK := options.ZoneSlots[value.SourceZone]
		dst, dstOK := options.ZoneSlots[value.DestinationZone]
		value.KernelCacheVerified = sourceMatches && destinationMatches && srcOK && dstOK &&
			dataplane.CacheHit(value.KernelMark, dataplane.CacheMark{Epoch: options.Epoch, SourceZoneSlot: src, DestinationZoneSlot: dst}, true)
		return value
	}
}

func (s *RuntimeServiceAdapter) SessionStats(context.Context) (domain.RuntimeStats, error) {
	if s.Runtime == nil {
		return domain.RuntimeStats{}, errors.New("runtime unavailable")
	}
	v := s.Runtime.Stats()
	dashboard := s.dashboardCounts()
	return domain.RuntimeStats{Dashboard: dashboard, M2: s.Runtime.m2Stats(), ActiveSessions: dashboard.Active, Created: v.Created, Closed: v.Closed, Invalidated: v.Invalidated, TrackingDrops: v.TrackingDrops, CapacityDrops: v.CapacityDrops, EventDrops: v.EventDrops, Resyncs: v.Resyncs, DumpIncomplete: v.DumpIncomplete, LastDumpBytes: v.LastDumpBytes, LastDumpMillis: v.LastDumpMillis, GetChecks: v.GetChecks, GetUnavailable: v.GetUnavailable, ExpiryBacklog: v.ExpiryBacklog, ExpiryOldestSeconds: v.ExpiryOldestSeconds}, nil
}
func (s *RuntimeServiceAdapter) RuntimeHealth(context.Context) (domain.RuntimeHealth, error) {
	if s.Runtime == nil {
		return domain.RuntimeHealth{Status: "degraded", Message: "runtime unavailable", UpdatedAt: time.Now().UTC()}, nil
	}
	ready, message := s.Runtime.Health()
	status := "healthy"
	if !ready {
		status = "degraded"
	}
	return domain.RuntimeHealth{Status: status, Message: message, Generation: s.Runtime.CurrentGeneration(), UpdatedAt: time.Now().UTC()}, nil
}
func (s *RuntimeServiceAdapter) RevokeSession(ctx context.Context, id, reason string) error {
	if s.Runtime == nil {
		return errors.New("runtime unavailable")
	}
	// Preserve the IPC operation name for compatibility; management DELETE
	// ends the kernel state as well as revoking the forwarding decision.
	return s.Runtime.TerminateContext(ctx, id, reason)
}
func (s *RuntimeServiceAdapter) AddTemporaryBlock(ctx context.Context, block domain.TemporaryBlock) error {
	if s.Runtime == nil {
		return errors.New("runtime unavailable")
	}
	return s.Runtime.AddTemporaryBlockContext(ctx, block)
}
func (s *RuntimeServiceAdapter) RemoveTemporaryBlock(ctx context.Context, indicator string) error {
	if s.Runtime == nil {
		return errors.New("runtime unavailable")
	}
	return s.Runtime.RemoveTemporaryBlockContext(ctx, indicator)
}
func (s *RuntimeServiceAdapter) ListTemporaryBlocks(_ context.Context) ([]domain.TemporaryBlock, error) {
	if s.Runtime == nil {
		return nil, errors.New("runtime unavailable")
	}
	return s.Runtime.Blocks(), nil
}
func (s *RuntimeServiceAdapter) ReadRuntimeEvents(_ context.Context, after uint64, max int) (domain.RuntimeEventPage, error) {
	if s.Runtime == nil {
		return domain.RuntimeEventPage{}, errors.New("runtime unavailable")
	}
	items, gap, next := s.Runtime.Events.Read(after, max)
	return domain.RuntimeEventPage{Items: items, StreamID: s.Runtime.Events.StreamID(), GapFrom: gap, NextSequence: next}, nil
}

func (s *RuntimeServiceAdapter) InspectionHealth(context.Context) (domain.InspectionHealth, error) {
	health := domain.InspectionHealth{Status: "disabled", Sources: map[string]domain.InspectionSourceStatus{}, Stats: map[string]uint64{}, UpdatedAt: time.Now().UTC()}
	if s.Runtime == nil {
		return health, errors.New("runtime unavailable")
	}
	health.Generation = s.Runtime.CurrentGeneration()
	coordinator := s.Runtime.InspectionRuntime()
	if coordinator == nil {
		return health, nil
	}
	health.Enabled = true
	health.Status = "healthy"
	sources := coordinator.Health()
	if len(sources) == 0 {
		health.Status = "degraded"
		health.Reason = "no configured inspection sensor source"
	}
	for id, value := range sources {
		var heartbeatAge *int64
		if value.LastHeartbeat != nil {
			age := time.Since(*value.LastHeartbeat).Milliseconds()
			if age < 0 {
				age = 0
			}
			heartbeatAge = &age
		}
		health.Sources[id] = domain.InspectionSourceStatus{SensorID: value.SensorID, SensorEnabled: value.SensorEnabled, SensorEpoch: value.SensorEpoch, ConfigHash: value.ConfigHash, RulesetID: value.RulesetID, Mode: value.Mode, ReaderActive: value.ReaderActive, ProcessReachable: value.ProcessReachable, CaptureLive: value.CaptureLive, HeartbeatAgeMillis: heartbeatAge, State: value.State, Reason: value.Reason, LastRead: value.LastRead, LastHeartbeat: value.LastHeartbeat, Counters: sourceCounters(value.Counters), ReaderStats: cloneReaderStats(value.ReaderStats)}
		if value.State != "HEALTHY" && value.State != "DISABLED" {
			health.Status = "degraded"
		}
	}
	if s.InspectionQueueStatus != nil {
		health.IPSQueue = s.InspectionQueueStatus()
		if health.IPSQueue.Requested && (!health.IPSQueue.Configured || !health.IPSQueue.CaptureLive || !health.IPSQueue.LeaseActive) {
			health.Status = "degraded"
			if health.Reason == "" {
				health.Reason = "IPS requested but capture/lease readiness is incomplete"
			}
		}
	}
	health.Stats = coordinator.Stats()
	return health, nil
}

func sourceCounters(value inspection.SensorCounters) domain.SensorCounters {
	return domain.SensorCounters{UptimeSeconds: value.UptimeSeconds, CapturedPackets: value.CapturedPackets, CaptureDrops: value.CaptureDrops, NFQueueDrops: value.NFQueueDrops, SourceTimestamp: value.SourceTimestamp}
}

func cloneReaderStats(value map[string]uint64) map[string]uint64 {
	result := make(map[string]uint64, len(value))
	for key, count := range value {
		result[key] = count
	}
	return result
}
func (s *RuntimeServiceAdapter) InspectionCapabilities(context.Context) (domain.InspectionCapabilities, error) {
	hashes := map[string]string{}
	limits := domain.DefaultInspectionLimits()
	if s.Runtime != nil {
		if coordinator := s.Runtime.InspectionRuntime(); coordinator != nil {
			for id, source := range coordinator.Health() {
				if source.ConfigHash != "" {
					key := id
					if source.RulesetID != "" {
						key += ":" + source.RulesetID
					}
					hashes[key] = source.ConfigHash
				}
			}
		}
	}
	return domain.InspectionCapabilities{Supported: true, Modes: []domain.InspectionMode{domain.InspectionModeIDS, domain.InspectionModeIPS}, Applications: []string{"HTTP", "TLS", "DNS", "SSH"}, FailModes: []string{"OPEN"}, Rulesets: []string{config.BuiltinM3RulesetID}, ApplicationMatchModes: []string{config.ApplicationMatchRestrictL3Allow}, Limitations: []string{"asynchronous application classification", "no TLS decryption", "no HTTP/3 inspection", "IPS fail-open only"}, RuntimeIPCVersion: domain.RuntimeIPCProtocolVersion, BuildVersion: runtimeBuildVersion(), Semantics: config.ApplicationMatchRestrictL3Allow, RulesetHashes: hashes, Limits: limits}, nil
}

func runtimeBuildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unavailable"
	}
	version := info.Main.Version
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && setting.Value != "" {
			if len(setting.Value) > 12 {
				setting.Value = setting.Value[:12]
			}
			if version == "" || version == "(devel)" {
				return "devel+" + setting.Value
			}
			return version + "+" + setting.Value
		}
	}
	if version == "" {
		return "unavailable"
	}
	return version
}
func (s *RuntimeServiceAdapter) ListSecurityEvents(_ context.Context, query domain.SecurityQuery) (domain.SecurityEventPage, error) {
	if s.Runtime == nil {
		return domain.SecurityEventPage{}, errors.New("inspection runtime unavailable")
	}
	if coordinator := s.Runtime.InspectionRuntime(); coordinator != nil {
		return coordinator.SecurityEvents().Query(query), nil
	}
	if s.Config != nil && domain.UsesM3(s.Config.Running()) {
		return domain.SecurityEventPage{}, errors.New("inspection runtime unavailable")
	}
	if s.Runtime.Events == nil {
		return domain.SecurityEventPage{}, errors.New("runtime event stream unavailable")
	}
	// Disabled inspection is a valid configuration, not an engine outage. The
	// empty stream has an engine/generation identity without allocating another
	// event store. Switching from an enabled store explicitly resets its cursor.
	streamID := fmt.Sprintf("disabled-%s-%d", s.Runtime.Events.StreamID(), s.Runtime.CurrentGeneration())
	reset := query.StreamID != "" && query.StreamID != streamID || query.AfterSequence != 0
	return domain.SecurityEventPage{Items: []domain.ThreatEvent{}, StreamID: streamID,
		NextCursor: streamID + ":0", Gap: reset, ResetRequired: reset}, nil
}
func (s *RuntimeServiceAdapter) GetSecurityEvent(_ context.Context, id string) (domain.ThreatEvent, error) {
	if s.Runtime == nil {
		return domain.ThreatEvent{}, errors.New("inspection runtime unavailable")
	}
	coordinator := s.Runtime.InspectionRuntime()
	if coordinator == nil {
		if s.Config != nil && domain.UsesM3(s.Config.Running()) {
			return domain.ThreatEvent{}, errors.New("inspection runtime unavailable")
		}
		return domain.ThreatEvent{}, ErrSecurityEventNotFound
	}
	value, ok := coordinator.SecurityEvents().Get(id)
	if !ok {
		return domain.ThreatEvent{}, ErrSecurityEventNotFound
	}
	return value, nil
}
