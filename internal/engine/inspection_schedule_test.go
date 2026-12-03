package engine

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

func inspectionScheduleFixture(t *testing.T, count int, observedAt time.Time) (*InspectionRuntime, []string) {
	t.Helper()
	source := conntrack.NewFakeSource(1)
	runtime := NewRuntime(source, m3RuntimeProgram(t), 1, session.RuntimeLimits{MaxSessions: count + 1})
	coordinator := NewInspectionRuntime(runtime, domain.DefaultInspectionLimits(), nil)
	ids := make([]string, 0, count)
	for id := 1; id <= count; id++ {
		record := runtimeRecord(uint32(id))
		source.SetSnapshot(record)
		value, _, err := runtime.Store.Apply(record, observedAt)
		if err != nil {
			t.Fatal(err)
		}
		next := domain.DefaultSessionInspection()
		next.Generation = 1
		next.Mode = domain.InspectionModeIPS
		next.AppPolicyState = domain.AppPolicyMismatch
		next.Application = domain.ApplicationIdentity{Name: "SSH", Confidence: domain.ApplicationConfidenceVerified,
			Source: domain.ApplicationSourceSuricataAppProto}
		next.Enforcement = domain.EnforcementResult{Mechanism: domain.EnforcementNFTSessionGuard,
			RequestedAction: domain.DecisionDrop, Status: domain.EnforcementApplied, ObservedAt: &observedAt,
			OperationID: fmt.Sprintf("guard-install-%d", id)}
		if _, err := runtime.Store.UpdateInspection(value.SessionID, value.Identity, 1, 0, next); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, value.SessionID)
	}
	runtime.Store.RebuildInspectionSchedule(observedAt)
	return coordinator, ids
}

func TestInspectionScheduleReachesEveryDueGuardBeyondOldLimit(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 600, now.Add(-21*time.Second))
	executor := &recordingInspectionExecutor{}
	coordinator.SetExecutor(executor)
	wake := make(chan struct{}, 1)
	for batch := 0; batch < 10; batch++ {
		coordinator.queueInspectionWork(now, wake)
		for len(coordinator.guardWork) > 0 {
			coordinator.executeGuardWork(context.Background(), <-coordinator.guardWork)
		}
	}
	seen := map[string]bool{}
	for _, intent := range executor.intents {
		if intent.Kind != domain.IntentRenewAppGuard || seen[intent.SessionID] {
			t.Fatalf("duplicate or incorrect intent %+v", intent)
		}
		seen[intent.SessionID] = true
	}
	if len(seen) != len(ids) || coordinator.scheduleMissed.Load() != 0 {
		t.Fatalf("renewed %d out of %d, missed %d", len(seen), len(ids), coordinator.scheduleMissed.Load())
	}
	t.Logf("renewed all %d due guards", len(ids))
}

func TestInspectionScheduleReturnsClaimsWhenQueueIsFull(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 65, now.Add(-21*time.Second))
	executor := &recordingInspectionExecutor{}
	coordinator.SetExecutor(executor)
	wake := make(chan struct{}, 1)
	coordinator.queueInspectionWork(now, wake)
	coordinator.queueInspectionWork(now, wake)
	if len(coordinator.guardWork) != 64 || coordinator.scheduleRetries.Load() != 1 {
		t.Fatal("guard queue did not reschedule the unqueued claim")
	}
	for len(coordinator.guardWork) > 0 {
		coordinator.executeGuardWork(context.Background(), <-coordinator.guardWork)
	}
	coordinator.queueInspectionWork(now.Add(time.Second), wake)
	coordinator.executeGuardWork(context.Background(), <-coordinator.guardWork)
	if len(executor.intents) != len(ids) {
		t.Fatalf("renewed %d of %d", len(executor.intents), len(ids))
	}
}

func TestInspectionScheduleExpiresUnconfirmedGuardAndInstallsThroughCurrentPolicy(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now.Add(-61*time.Second))
	store := coordinator.runtime.Store
	executor := &recordingInspectionExecutor{}
	coordinator.SetExecutor(executor)
	wake := make(chan struct{}, 1)
	coordinator.queueInspectionWork(now, wake)
	expired, _ := store.Get(ids[0])
	if expired.Inspection.Enforcement.Status != domain.EnforcementUnavailable || coordinator.scheduleMissed.Load() != 1 {
		t.Fatalf("overdue guard retained applied status: %+v", expired.Inspection)
	}
	coordinator.queueInspectionWork(now.Add(6*time.Second), wake)
	select {
	case work := <-coordinator.guardWork:
		coordinator.executeGuardWork(context.Background(), work)
	default:
		t.Fatal("missing retry work after expiry")
	}
	recovered, _ := store.Get(ids[0])
	if len(executor.intents) != 1 || executor.intents[0].Kind != domain.IntentInstallAppGuard ||
		recovered.Inspection.Enforcement.Status != domain.EnforcementApplied ||
		recovered.EffectiveDecision != domain.DecisionDrop {
		t.Fatalf("current policy did not restore guard: intents=%v current=%+v", executor.intents, recovered.Inspection)
	}
}

func TestInspectionScheduleFencesClaimsAtGenerationChangeAndClose(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 2, now.Add(-21*time.Second))
	store := coordinator.runtime.Store
	work, _ := store.TakeDueInspectionWork(now, len(ids))
	if len(work) != len(ids) {
		t.Fatal("expected two due claims")
	}
	if _, err := store.Invalidate(work[0].SessionID, 2, "new generation", now); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(work[1].SessionID, "closed", now); err != nil {
		t.Fatal(err)
	}
	for _, item := range work {
		store.RescheduleInspectionWork(item, now)
		if _, exists := store.CurrentInspectionWork(item); exists {
			t.Fatal("superseded work retained an active claim")
		}
	}
	if store.InspectionScheduleSize() != 0 {
		t.Fatalf("superseded work leaked timer entries: %d", store.InspectionScheduleSize())
	}
}

func TestInspectionScheduleAppDeadlineSurvivesMetadataUpdate(t *testing.T) {
	now := time.Now()
	runtime := NewRuntime(nil, m3RuntimeProgram(t), 1, session.RuntimeLimits{})
	coordinator := NewInspectionRuntime(runtime, domain.DefaultInspectionLimits(), nil)
	store := runtime.Store
	store.RebuildInspectionSchedule(now)
	record, _, err := store.Apply(runtimeRecord(1), now)
	if err != nil {
		t.Fatal(err)
	}
	next := domain.DefaultSessionInspection()
	next.Generation = 1
	next.Mode = domain.InspectionModeIPS
	next.AppPolicyState = domain.AppPolicyPending
	next.AppDeadline = timePtr(now.Add(time.Second))
	updated, err := store.UpdateInspection(record.SessionID, record.Identity, 1, 0, next)
	if err != nil {
		t.Fatal(err)
	}
	next.Reason = "new metadata"
	if _, err := store.UpdateInspection(record.SessionID, record.Identity, 1, updated.Inspection.Revision, next); err != nil {
		t.Fatal(err)
	}
	coordinator.queueInspectionWork(now.Add(time.Second), make(chan struct{}, 1))
	final, _ := store.Get(record.SessionID)
	if final.Inspection.AppPolicyState != domain.AppPolicyUnknownAllowed || store.InspectionScheduleSize() != 0 {
		t.Fatalf("App-ID deadline was lost: %+v", final.Inspection)
	}
}

func TestInspectionScheduleRecoversPendingGuardAfterCoordinatorReplacement(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now)
	store := coordinator.runtime.Store
	value, _ := store.Get(ids[0])
	next := value.Inspection.Clone()
	next.Enforcement.Status = domain.EnforcementPending
	next.Enforcement.ObservedAt = nil
	if _, err := store.UpdateInspection(value.SessionID, value.Identity, 1, next.Revision, next); err != nil {
		t.Fatal(err)
	}
	work, _ := store.TakeDueInspectionWork(now.Add(6*time.Second), 1)
	if len(work) != 1 {
		t.Fatal("interrupted install has no retry")
	}
	store.ClearInspectionSchedule()
	store.RebuildInspectionSchedule(now)
	if _, ok := store.CurrentInspectionWork(work[0]); ok {
		t.Fatal("old coordinator retained an outstanding claim")
	}
	replacement := NewInspectionRuntime(coordinator.runtime, domain.DefaultInspectionLimits(), nil)
	executor := &recordingInspectionExecutor{}
	replacement.SetExecutor(executor)
	replacement.queueInspectionWork(now.Add(6*time.Second), make(chan struct{}, 1))
	replacement.executeGuardWork(context.Background(), <-replacement.guardWork)
	final, _ := store.Get(ids[0])
	if len(executor.intents) != 1 || final.Inspection.Enforcement.Status != domain.EnforcementApplied {
		t.Fatalf("pending guard was stranded after replacing coordinator: %+v", final.Inspection)
	}
}

func TestInspectionGuardRenewalSurvivesMetadataWhileKernelIOIsRunning(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now.Add(-21*time.Second))
	store := coordinator.runtime.Store
	before, _ := store.Get(ids[0])
	coordinator.SetExecutor(inspectionExecutorFunc(func(_ context.Context, intent domain.InspectionIntent) (domain.EnforcementResult, error) {
		current, _ := store.Get(ids[0])
		next := current.Inspection.Clone()
		next.LastEventID = "new-packet-observation"
		if _, err := store.UpdateInspection(current.SessionID, current.Identity, 1, next.Revision, next); err != nil {
			t.Fatal(err)
		}
		return domain.EnforcementResult{Mechanism: domain.EnforcementNFTSessionGuard, Scope: domain.EnforcementScopeSession,
			Status: domain.EnforcementApplied, OperationID: intent.OperationID, RequestedAction: intent.RequestedAction,
			ObservedAt: &now}, nil
	}))
	coordinator.queueInspectionWork(now, make(chan struct{}, 1))
	coordinator.executeGuardWork(context.Background(), <-coordinator.guardWork)
	after, _ := store.Get(ids[0])
	if after.Inspection.LastEventID != "new-packet-observation" || !after.Inspection.Enforcement.ObservedAt.Equal(now) ||
		after.Inspection.Revision <= before.Inspection.Revision {
		t.Fatalf("metadata stranded guard renewal: %+v", after.Inspection)
	}
}

func TestInspectionScheduleExpiryWatchdogInvalidatesQueuedRenewal(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now.Add(-21*time.Second))
	store := coordinator.runtime.Store
	work, _ := store.TakeDueInspectionWork(now, 1)
	if len(work) != 1 {
		t.Fatal("no queued renewal")
	}
	coordinator.queueInspectionWork(now.Add(40*time.Second), make(chan struct{}, 1))
	coordinator.SetExecutor(&recordingInspectionExecutor{})
	coordinator.executeGuardWork(context.Background(), work[0])
	current, _ := store.Get(ids[0])
	if current.Inspection.Enforcement.Status != domain.EnforcementUnavailable || coordinator.scheduleMissed.Load() != 1 {
		t.Fatalf("late queued renewal overrode expiry: %+v", current.Inspection)
	}
}

func TestInspectionGuardRenewalChecksReturnedKernelIncarnation(t *testing.T) {
	now := time.Now()
	coordinator, _ := inspectionScheduleFixture(t, 1, now.Add(-21*time.Second))
	executor := &recordingInspectionExecutor{}
	coordinator.SetExecutor(executor)
	source := coordinator.runtime.Source
	coordinator.runtime.Source = fencedRefreshSource{Source: source,
		get: func(ctx context.Context, identity conntrack.Identity) (conntrack.Record, error) {
			record, err := source.Get(ctx, identity)
			record.Identity.KernelStart++
			return record, err
		}}
	coordinator.queueInspectionWork(now, make(chan struct{}, 1))
	coordinator.executeGuardWork(context.Background(), <-coordinator.guardWork)
	if len(executor.intents) != 0 || coordinator.scheduleRetries.Load() != 1 {
		t.Fatalf("reused incarnation reached kernel mutation: %v", executor.intents)
	}
}

func TestClosingSessionCleansUnavailableGuardOwnership(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now)
	current, _ := coordinator.runtime.Store.Get(ids[0])
	next := current.Inspection.Clone()
	next.Enforcement.Status = domain.EnforcementUnavailable
	current, err := coordinator.runtime.Store.UpdateInspection(current.SessionID, current.Identity, 1, next.Revision, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.runtime.Store.Delete(current.SessionID, "closed", now); err != nil {
		t.Fatal(err)
	}
	coordinator.OnSessionClosed(current)
	select {
	case cleanup := <-coordinator.intentQueue:
		if cleanup.Kind != domain.IntentRemoveAppGuard || cleanup.Identity != current.Identity {
			t.Fatalf("wrong cleanup intent: %+v", cleanup)
		}
	default:
		t.Fatal("an unverified/expired guard leaked its owned chain and set")
	}
}

func TestInspectionScheduleRetriesFailedGuardRemoval(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now)
	store := coordinator.runtime.Store
	current, _ := store.Get(ids[0])
	next := current.Inspection.Clone()
	next.Mode, next.AppPolicyState = domain.InspectionModeOff, domain.AppPolicyNotApplicable
	next.Enforcement = domain.EnforcementResult{Mechanism: domain.EnforcementNFTSessionGuard,
		RequestedAction: domain.DecisionAllow, Status: domain.EnforcementPending, OperationID: "remove-guard"}
	if _, err := store.UpdateInspection(current.SessionID, current.Identity, 1, next.Revision, next); err != nil {
		t.Fatal(err)
	}
	calls := 0
	coordinator.SetExecutor(inspectionExecutorFunc(func(_ context.Context, intent domain.InspectionIntent) (domain.EnforcementResult, error) {
		calls++
		result := unavailableGuard(intent, "temporary kernel error")
		if calls > 1 {
			result.Status = domain.EnforcementApplied
		}
		return result, nil
	}))
	wake := make(chan struct{}, 1)
	for index := 0; index < 2; index++ {
		coordinator.queueInspectionWork(now.Add(time.Duration(6+index)*time.Second), wake)
		select {
		case work := <-coordinator.guardWork:
			if work.Kind != session.InspectionGuardRemoval {
				t.Fatalf("wrong operation for retired guard: %+v", work)
			}
			coordinator.executeGuardWork(context.Background(), work)
		default:
			t.Fatal("failed removal lost its scheduled retry")
		}
	}
	final, _ := store.Get(ids[0])
	if calls != 2 || store.InspectionScheduleSize() != 0 ||
		final.Inspection.Enforcement.Status != domain.EnforcementApplied ||
		final.Inspection.Enforcement.RequestedAction != domain.DecisionAllow {
		t.Fatalf("retired guard was not reclaimed: calls=%d state=%+v", calls, final.Inspection)
	}
}

func TestInspectionScheduleReinstallsGuardForNewPolicyGeneration(t *testing.T) {
	now := time.Now()
	coordinator, ids := inspectionScheduleFixture(t, 1, now)
	runtime := coordinator.runtime
	program := m3RuntimeProgram(t)
	for key, selection := range program.Selections {
		selection.Generation = 2
		program.Selections[key] = selection
	}
	if err := runtime.Activate(program, 2, "same application restriction, new generation"); err != nil {
		t.Fatal(err)
	}
	current, _ := runtime.Store.Get(ids[0])
	coordinator.handleSessionChanged(sessionChange{sessionID: current.SessionID, identity: current.Identity})
	current, _ = runtime.Store.Get(ids[0])
	if current.Inspection.Generation != 2 || current.Inspection.Enforcement.Status != domain.EnforcementPending ||
		current.Inspection.Enforcement.RequestedAction != domain.DecisionDrop || runtime.Store.InspectionScheduleSize() != 1 {
		t.Fatalf("policy cutover lost guard ownership: %+v", current.Inspection)
	}
	select {
	case intent := <-coordinator.intentQueue:
		if intent.Generation != 2 || intent.Kind != domain.IntentInstallAppGuard {
			t.Fatalf("guard was not rebound to the new generation: %+v", intent)
		}
	default:
		t.Fatal("missing guard installation after policy cutover")
	}
}
