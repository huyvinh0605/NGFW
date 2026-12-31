package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
)

const admissionPollInterval = 5 * time.Second
const admissionSampleLifetime = 15 * time.Second

type admissionRuntimeDeps struct {
	running           func() (domain.Config, uint64, bool)
	activation        func() (dataplane.ActivationSnapshot, string)
	read              func(context.Context, dataplane.AdmissionPlan) ([]domain.AdmissionStatistics, error)
	readComposed      func(context.Context, *dataplane.ComposedAdmissionArtifact) ([]domain.AdmissionStatistics, error)
	compile           func(domain.Config, uint64, connectivity.Capabilities) (connectivity.Program, error)
	disabled          func(context.Context) error
	now               func() time.Time
	connectionInput   func(context.Context, ConnectionInputCursor, int) (ConnectionInputBatch, error)
	connectionStatus  func(context.Context) (domain.AdmissionConnectionInput, error)
	resyncConnections func()
}

// AdmissionRuntime is a bounded observer, never an enforcement sidecar. All
// mutations still belong to the shared dataplane activation transaction.
type AdmissionRuntime struct {
	deps        admissionRuntimeDeps
	reservation dataplane.AdmissionReservation
	epoch       string
	events      *ProtectionEventStore
	poll        sync.Mutex
	mu          sync.RWMutex
	key         string
	health      domain.ProtectionHealth
	items       []domain.AdmissionStatistics
	lastGood    []domain.AdmissionStatistics
	transition  string
	inspection  bool
}

// Install once during trusted assembly, before publishing the IPC service.
// A capability DTO or Candidate configuration cannot install a backend.
func (s *RuntimeServiceAdapter) InstallAdmissionRuntime(controller *dataplane.Controller, backend *dataplane.NftRunner) error {
	if s == nil || s.admission != nil || controller == nil || backend == nil {
		return domain.ErrProtectionUnsupported
	}
	epoch, err := s.protectionEpoch()
	if err != nil {
		return err
	}
	r, ready := backend.AdmissionReservation()
	if !ready {
		return domain.ErrProtectionUnsupported
	}
	runtime, err := newAdmissionRuntime(epoch, r, admissionRuntimeDeps{
		running: func() (domain.Config, uint64, bool) {
			c, v, ok := s.Config.TryRunningSnapshot()
			return c, v.Version, ok
		},
		activation:   controller.AdmissionActivationSnapshot,
		read:         backend.ReadAdmissionSample,
		readComposed: backend.ReadComposedAdmissionSample,
		compile:      backend.CompileRegisteredAdmissionProgram,
		disabled:     backend.CheckAdmissionDisabled,
		now:          time.Now,
	})
	if err != nil {
		return err
	}
	s.Runtime.enableConnectionInput(connectionInputCapacity)
	runtime.deps.connectionInput = s.Runtime.ReadConnectionInput
	runtime.deps.connectionStatus = s.Runtime.connectionInputStatus
	runtime.deps.resyncConnections = s.Runtime.requestConnectionResync
	s.admission = runtime
	runtime.inspection = backend.ComposedAdmissionRegistered()
	return nil
}

func newAdmissionRuntime(epoch string, reservation dataplane.AdmissionReservation, deps admissionRuntimeDeps) (*AdmissionRuntime, error) {
	if deps.running == nil || deps.activation == nil || deps.read == nil || deps.disabled == nil || deps.now == nil {
		return nil, domain.ErrProtectionUnsupported
	}
	store, err := NewProtectionEventStore(epoch, 2048, 4<<20, 8<<10)
	if err != nil {
		return nil, err
	}
	return &AdmissionRuntime{deps: deps, reservation: reservation, epoch: epoch, events: store}, nil
}

func (s *RuntimeServiceAdapter) RunAdmission(ctx context.Context) {
	if s.admission == nil {
		return
	}
	s.admission.Run(ctx)
}

func (r *AdmissionRuntime) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_ = r.Poll(ctx) // cached health carries failures, without a per-poll log flood
		// A fixed-phase ticker can repeatedly collide with periodic network
		// maintenance's activation lock. Retry a busy publication cheaply and
		// schedule normal sampling from completion, not the old timer phase.
		delay := admissionPollInterval
		r.mu.RLock()
		if r.health.State == "PREPARING" {
			delay = 250 * time.Millisecond
		}
		r.mu.RUnlock()
		timer.Reset(delay)
	}
}

func (r *AdmissionRuntime) CompileProgram(c domain.Config, generation uint64, caps connectivity.Capabilities) (connectivity.Program, error) {
	if r.deps.compile != nil {
		return r.deps.compile(c, generation, caps)
	}
	return dataplane.CompileAdmissionProgram(c, generation, r.reservation, caps)
}

type admissionIdentity struct {
	key      string
	health   domain.ProtectionHealth
	plan     *dataplane.AdmissionPlan
	composed *dataplane.ComposedAdmissionArtifact
}

// No native I/O and no waiting for an in-flight activation on the API path.
func (r *AdmissionRuntime) identity() admissionIdentity {
	c, generation, available := r.deps.running()
	if !available {
		r.mu.RLock()
		h := r.health
		r.mu.RUnlock()
		h.SchemaVersion, h.RuntimeEpoch = 1, r.epoch
		if h.MLState == "" {
			h.MLState = "UNKNOWN"
		}
		h.ObservedAt, h.State, h.Reason = r.deps.now().UTC(), "PREPARING", "configuration publication is in progress; generation is the last sampled value"
		return admissionIdentity{health: h}
	}
	snapshot, activation := r.deps.activation()
	digest := configDigest(c)
	i := admissionIdentity{key: fmt.Sprintf("%d:%s", generation, digest), health: domain.ProtectionHealth{
		SchemaVersion: 1, RuntimeEpoch: r.epoch, Generation: generation,
		ObservedAt: r.deps.now().UTC(), MLState: flowMLState(c), Configured: domain.UsesProtection(c), State: "OFF",
	}}
	if activation == "PREPARING" || activation == "RECOVERY_REQUIRED" {
		i.health.State, i.health.Reason = activation, "dataplane activation is not finalized"
		return i
	}
	if activation != "READY" && activation != "ABSENT" {
		i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "unknown dataplane activation state"
		return i
	}
	if !i.health.Configured {
		if snapshot.AdmissionPlan != nil || snapshot.InspectionAdmission != nil {
			i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "disabled Running configuration differs from installed Admission"
		}
		return i
	}
	if activation != "READY" || snapshot.Generation != generation || configDigest(snapshot.Config) != digest {
		i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "Running configuration and Admission activation identity differ"
		return i
	}
	if snapshot.InspectionAdmission != nil {
		bundle, err := dataplane.CompileActivationSnapshot(snapshot)
		if err != nil || bundle.ComposedAdmission == nil || r.deps.readComposed == nil {
			i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "composed Admission backend or snapshot unavailable"
			return i
		}
		plan, err := bundle.ComposedAdmission.CounterPlan()
		if err != nil {
			i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "invalid composed Admission counter identity"
			return i
		}
		i.composed = bundle.ComposedAdmission
		i.plan = &plan
	} else {
		if snapshot.AdmissionPlan == nil || snapshot.AdmissionPlan.Generation != generation {
			i.health.State, i.health.Reason = "RECOVERY_REQUIRED", "Admission plan generation differs"
			return i
		}
		i.plan = snapshot.AdmissionPlan
	}
	i.key += ":" + snapshot.ArtifactHash + ":" + i.plan.Digest
	i.health.State = "READY" // provisional; View requires a fresh matching sample
	return i
}

func (r *AdmissionRuntime) View() (domain.ProtectionHealth, domain.ProtectionStatistics) {
	i := r.identity()
	// Read M2 before taking the Admission cache lock. The source is local and
	// bounded; it neither polls conntrack nor mutates the installed limiter.
	var connections *domain.AdmissionConnectionInput
	if r.deps.connectionStatus != nil {
		if status, err := r.deps.connectionStatus(context.Background()); err == nil {
			connections = &status
		} else {
			connections = &domain.AdmissionConnectionInput{Source: "M2_CONNTRACK", State: "UNAVAILABLE", Consistency: "ASYNCHRONOUS_NON_ATOMIC", Reason: "M2 observation snapshot is temporarily unavailable"}
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	h := i.health
	items := []domain.AdmissionStatistics{}
	if h.State == "READY" || h.State == "OFF" {
		if r.key != i.key || r.health.ObservedAt.IsZero() {
			h.State, h.Reason = "PREPARING", "Admission kernel state has not been sampled for this activation"
		} else {
			h = r.health
			items = cloneAdmissionItems(r.items)
			age := r.deps.now().Sub(h.ObservedAt)
			if age < 0 || age > admissionSampleLifetime {
				h.State, h.Reason = "DEGRADED", "Admission telemetry has expired"
				staleAdmissionItems(items, "SAMPLE_EXPIRED")
			}
		}
	}
	h.ConnectionInput = connections
	return h, domain.ProtectionStatistics{SchemaVersion: 1, State: h.State, RuntimeEpoch: r.epoch, Generation: h.Generation, Items: items, Reason: h.Reason}
}

// ReadConnectionInput is the read-only adapter for a connection backend. It
// shares M2's source and resync protocol; it does not grant kernel mutation or
// silently turn asynchronous observations into enforcement capability.
func (r *AdmissionRuntime) ReadConnectionInput(ctx context.Context, cursor ConnectionInputCursor, limit int) (ConnectionInputBatch, error) {
	if r.deps.connectionInput == nil {
		return ConnectionInputBatch{}, domain.ErrProtectionUnsupported
	}
	batch, err := r.deps.connectionInput(ctx, cursor, limit)
	if err == nil && (batch.Gap || batch.Status.State == "DEGRADED" || batch.Status.State == "WAITING") && r.deps.resyncConnections != nil {
		r.deps.resyncConnections()
	}
	return batch, err
}

func (r *AdmissionRuntime) Poll(ctx context.Context) error {
	if !r.poll.TryLock() {
		return errors.New("Admission poll already in progress")
	}
	defer r.poll.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	i := r.identity()
	if i.health.State != "READY" && i.health.State != "OFF" {
		r.publish(i, nil, nil)
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	var items []domain.AdmissionStatistics
	var err error
	if i.health.State == "OFF" {
		err = r.deps.disabled(readCtx)
	} else if i.composed != nil {
		items, err = r.deps.readComposed(readCtx, i.composed)
	} else {
		items, err = r.deps.read(readCtx, *i.plan)
	}
	if err == nil {
		err = readCtx.Err()
	}
	cancel()
	next := r.identity()
	if i.key != next.key || next.health.State != i.health.State {
		changed := errors.New("Admission activation changed during counter read")
		r.publish(next, nil, changed)
		return changed
	}
	i.health.ObservedAt = r.deps.now().UTC()
	if err == nil && i.plan != nil {
		err = validateAdmissionSample(*i.plan, items)
	}
	return r.publish(i, items, err)
}

func (r *AdmissionRuntime) publish(i admissionIdentity, items []domain.AdmissionStatistics, readErr error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i.health.State == "PREPARING" {
		// Preserve the last valid incarnation across a prepare that might be
		// aborted. Otherwise the next poll would emit its old cumulative drops
		// again as if the counter had just been created.
		staleAdmissionItems(r.items, "ACTIVATION_IN_PROGRESS")
		r.health = i.health
		return readErr
	}
	if r.key != i.key {
		r.key, r.items, r.lastGood = i.key, nil, nil
	}
	if i.health.State == "READY" && i.plan != nil {
		items = cloneAdmissionItems(items)
		previous := map[string]domain.AdmissionStatistics{}
		for _, old := range r.lastGood {
			previous[old.RuleID] = old
		}
		if readErr == nil {
			for n := range items {
				items[n].SampledAt = i.health.ObservedAt
				old, ok := previous[items[n].RuleID]
				if ok && old.Epoch == items[n].Epoch && dataplane.AdmissionCounterDelta(old, items[n]).Stale {
					readErr = errors.New("counter rewind or sample time regression without new epoch")
					break
				}
			}
		}
		if readErr != nil {
			i.health.State, i.health.Reason = "DEGRADED", "Admission readback failed; last valid counters are stale"
			r.items = cloneAdmissionItems(r.lastGood)
			staleAdmissionItems(r.items, "COUNTER_READ_FAILED")
		} else {
			for _, item := range items {
				if item.Connection != nil {
					old, known := previous[item.RuleID]
					if !known || old.Epoch != item.Epoch {
						sample := item.Clone()
						sample.Reason = "OBJECT_EPOCH_FIRST_OBSERVED"
						if known {
							sample.Reason = "OBJECT_EPOCH_CHANGED"
						}
						e := domain.ProtectionEvent{SchemaVersion: 1, Kind: "COVERAGE", Generation: i.health.Generation,
							ObservedAt: i.health.ObservedAt, Correlation: "UNMATCHED",
							Summary: fmt.Sprintf("Rule %s: %s; epoch=%s; %s; previous population is not imported; M2 session lifetime is unchanged", item.RuleID, sample.Reason, item.Epoch, item.Connection.Coverage)}
						if err := r.appendEvent(e); err != nil {
							i.health.State, i.health.Reason = "DEGRADED", "Admission evidence retention unavailable"
						}
					}
				}
				delta := item.Clone()
				delta.Reason = "SINCE_COUNTER_CREATION"
				if old, ok := previous[item.RuleID]; ok && old.Epoch == item.Epoch {
					delta = dataplane.AdmissionCounterDelta(old, item)
					delta.Reason = "SINCE_LAST_VALID_SAMPLE"
				}
				if delta.WouldReject != nil && *delta.WouldReject > 0 {
					action := "rejected by Admission"
					if item.Mode == "OBSERVE" {
						action = "over limit, observe only"
					}
					e := domain.ProtectionEvent{SchemaVersion: 1, Kind: "ADMISSION", Generation: i.health.Generation,
						ObservedAt: i.health.ObservedAt, Correlation: "UNMATCHED", Admission: &delta,
						Summary: fmt.Sprintf("Rule %s: %d %s %s (%s); aggregate scope, no session attribution", item.RuleID, *delta.WouldReject, item.Unit, action, delta.Reason)}
					if err := r.appendEvent(e); err != nil {
						i.health.State, i.health.Reason = "DEGRADED", "Admission evidence retention unavailable"
					}
				}
			}
			r.items, r.lastGood = items, cloneAdmissionItems(items)
		}
	} else {
		r.items = nil
		if i.health.State == "OFF" && readErr != nil {
			i.health.State, i.health.Reason = "DEGRADED", "Admission is configured OFF but kernel absence could not be verified"
		}
	}
	transition := fmt.Sprintf("%s:%s:%s", i.key, i.health.State, i.health.Reason)
	if transition != r.transition {
		e := domain.ProtectionEvent{SchemaVersion: 1, Kind: "COVERAGE", Generation: i.health.Generation,
			ObservedAt: i.health.ObservedAt, Correlation: "UNMATCHED", Summary: strings.TrimSpace("Admission " + i.health.State + " " + i.health.Reason)}
		if err := r.appendEvent(e); err != nil {
			i.health.State, i.health.Reason = "DEGRADED", "Admission evidence retention unavailable"
		} else {
			r.transition = transition
		}
	}
	r.health = i.health
	return readErr
}

func (r *AdmissionRuntime) appendEvent(e domain.ProtectionEvent) error {
	encoded, err := json.Marshal(e)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	e.EventID = hex.EncodeToString(digest[:])
	_, err = r.events.Append(e, r.deps.now())
	return err
}

func validateAdmissionSample(plan dataplane.AdmissionPlan, items []domain.AdmissionStatistics) error {
	if len(items) != len(plan.Rules) {
		return errors.New("incomplete Admission sample")
	}
	expected := make(map[string]domain.AdmissionStatistics, len(plan.Rules))
	for _, rule := range plan.Rules {
		unit := "PACKETS"
		if rule.Rule.Metric == "BYTES_PER_SECOND" {
			unit = "L3_BYTES"
		}
		if rule.Rule.AlgorithmID == dataplane.AdmissionStockAlgorithm {
			unit = "PACKET_EVALUATIONS"
		}
		expected[rule.Rule.ID] = domain.AdmissionStatistics{Unit: unit, ScopeID: rule.Rule.Scope.ID, Target: rule.Rule.Target, Direction: rule.Rule.Scope.Direction, AlgorithmID: rule.Rule.AlgorithmID}
	}
	epoch := ""
	for _, item := range items {
		bound, ok := expected[item.RuleID]
		stock := item.AlgorithmID == dataplane.AdmissionStockAlgorithm
		if !ok || item.Unit != bound.Unit || !item.SameScope(bound) || item.Mode != plan.Mode || item.Stale || !strings.HasPrefix(item.Epoch, plan.Digest+":") || len(item.Epoch) > 128 || item.Observed == nil || item.Admitted == nil || item.Rejected == nil || item.WouldReject == nil && !(stock && plan.Mode == "OBSERVE") {
			return errors.New("Admission counter identity or completeness mismatch")
		}
		delete(expected, item.RuleID)
		handle, err := strconv.ParseUint(strings.TrimPrefix(item.Epoch, plan.Digest+":"), 10, 64)
		if err != nil || handle == 0 {
			return errors.New("invalid Admission table incarnation")
		}
		if epoch != "" && epoch != item.Epoch {
			return errors.New("mixed Admission counter incarnations")
		}
		epoch = item.Epoch
		if stock {
			expected := domain.StockConnectionAccounting(plan.Mode)
			if item.ConfirmedBypass == nil || item.Connection == nil || *item.Connection != *expected || plan.Mode == "OBSERVE" && (item.WouldReject != nil || *item.Rejected != 0) || plan.Mode == "ENFORCE" && *item.WouldReject != *item.Rejected {
				return errors.New("stock connlimit semantics mismatch")
			}
			continue // independent dump counters; native allocator drops unknown
		}
		if item.Connection != nil || item.ConfirmedBypass != nil {
			return errors.New("packet/byte sample cannot claim connection accounting")
		}
		if *item.Rejected > *item.Observed || *item.Admitted != *item.Observed-*item.Rejected || *item.WouldReject > *item.Observed || item.Mode == "OBSERVE" && *item.Rejected != 0 || item.Mode == "ENFORCE" && *item.Rejected != *item.WouldReject {
			return errors.New("Admission accounting inconsistent")
		}
	}
	return nil
}

func cloneAdmissionItems(in []domain.AdmissionStatistics) []domain.AdmissionStatistics {
	out := make([]domain.AdmissionStatistics, len(in))
	for n := range in {
		out[n] = in[n].Clone()
	}
	return out
}

func staleAdmissionItems(items []domain.AdmissionStatistics, reason string) {
	for n := range items {
		items[n].Stale, items[n].Reason = true, reason
	}
}
