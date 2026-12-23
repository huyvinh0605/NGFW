package dataplane

import (
	"context"
	"errors"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// PrepareAdmissionActivation constructs the complete immutable compiler
// identity. This pure seam does not grant authority to apply a new snapshot;
// the controller/adapter must still install and verify the Admission backend.
// OFF goes through the exact existing schema-4 path, preserving legacy bytes.
func PrepareAdmissionActivation(value domain.Config, generation uint64, options M2CompileOptions, reservation AdmissionReservation, networkServices bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	plan, err := CompileAdmissionPlan(value, generation, reservation)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	if plan == nil {
		return prepareActivation(value, generation, options, networkServices, ActivationSnapshotSchema)
	}
	if _, err = RenderAdmissionTable(*plan); err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	projection := admissionLegacyProjection(value)
	snapshot, program, bundle, err := prepareActivation(projection, generation, options, networkServices, ActivationSnapshotSchema)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	configCopy, err := cloneActivationConfig(value)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	snapshot.Schema = ProtectionActivationSnapshotSchema
	snapshot.Config = configCopy
	snapshot.AdmissionPlan = plan
	clonedPlan := plan.Clone()
	bundle.AdmissionPlan = &clonedPlan
	snapshot.ArtifactHash, err = activationArtifactHash(snapshot)
	if err == nil {
		snapshot.StaticRulesetHash, err = rulesetBundleHash(bundle)
	}
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	return snapshot, program, bundle, nil
}

// A narrowly scoped compiler projection: only the already validated Admission
// mode is hidden from legacy compilers. Every M1-M5 field and deferred ML guard
// remains present. No caller outside the assembled snapshot compiler receives
// this projected configuration as Running or Candidate.
func admissionLegacyProjection(value domain.Config) domain.Config {
	value.Protection = domain.CloneProtectionConfig(value.Protection)
	if value.Protection != nil && value.Protection.Admission != nil {
		value.Protection.Admission.Mode = "OFF"
	}
	return value
}

func (c *Controller) requireAdmissionBackend(target ActivationSnapshot) error {
	if target.InspectionAdmission != nil {
		backend, ok := c.rules.(ComposedAdmissionActivationBackend)
		if !ok {
			return domain.ErrProtectionUnsupported
		}
		return backend.ValidateComposedAdmissionRegistration(*target.InspectionAdmission)
	}
	if target.AdmissionPlan == nil {
		return nil
	}
	backend, ok := c.rules.(AdmissionActivationBackend)
	if !ok {
		return errors.New("PROTECTION_UNSUPPORTED: admission activation backend is not assembled")
	}
	r, ready := backend.AdmissionReservation()
	if !ready {
		return errors.New("PROTECTION_UNSUPPORTED: admission deployment is not registered")
	}
	if !sameAdmissionReservation(r, target.AdmissionPlan.Reservation) {
		return errors.New("admission snapshot belongs to another registered platform")
	}
	return nil
}

func (c *Controller) hasRegisteredAdmission() bool {
	backend, ok := c.rules.(AdmissionActivationBackend)
	if !ok {
		return false
	}
	_, ready := backend.AdmissionReservation()
	return ready
}

func snapshotHasAdmission(snapshot *ActivationSnapshot) bool {
	return snapshot != nil && (snapshot.AdmissionPlan != nil || snapshot.InspectionAdmission != nil)
}

func (c *Controller) prepareRuntimeSnapshot(value domain.Config, generation uint64, options M2CompileOptions) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	return c.PrepareActivation(value, generation, options, false)
}

// PrepareActivation is the shared compiler seam used by the existing M5
// coordinator as well. networkServices is still granted only by its assembly.
func (c *Controller) PrepareActivation(value domain.Config, generation uint64, options M2CompileOptions, networkServices bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	if !domain.UsesProtection(value) {
		return prepareActivation(value, generation, options, networkServices, ActivationSnapshotSchema)
	}
	backend, ok := c.rules.(AdmissionActivationBackend)
	if !ok {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, domain.ErrProtectionUnsupported
	}
	r, ready := backend.AdmissionReservation()
	if !ready {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, domain.ErrProtectionUnsupported
	}
	if compiled, ok := c.rules.(interface {
		PrepareRegisteredAdmission(domain.Config, uint64, M2CompileOptions, bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error)
	}); ok {
		return compiled.PrepareRegisteredAdmission(value, generation, options, networkServices)
	}
	return PrepareAdmissionActivation(value, generation, options, r, networkServices)
}

func CompileAdmissionProgram(value domain.Config, generation uint64, r AdmissionReservation, caps connectivity.Capabilities) (connectivity.Program, error) {
	plan, err := CompileAdmissionPlan(value, generation, r)
	if err != nil {
		return connectivity.Program{}, err
	}
	if plan != nil {
		value = admissionLegacyProjection(value)
	}
	return connectivity.CompileForCapabilities(value, generation, caps)
}

// Telemetry never waits on a long activation while holding an API request.
func (c *Controller) AdmissionActivationSnapshot() (ActivationSnapshot, string) {
	if !c.mu.TryLock() {
		return ActivationSnapshot{}, "PREPARING"
	}
	defer c.mu.Unlock()
	if c.currentSnapshot == nil {
		return ActivationSnapshot{}, "ABSENT"
	}
	state := "READY"
	if c.recoveryPending {
		state = "RECOVERY_REQUIRED"
	} else if c.prepared {
		state = "PREPARING"
	}
	return cloneActivationSnapshot(*c.currentSnapshot), state
}

// Historical hashes were authenticated by the loader before this function.
// Reboot changes the platform/namespace identity. Recompile the SAME config,
// generation and M2 cache inputs with this startup's verified reservation;
// never install stale-boot rules or borrow the target generation's options.
func (c *Controller) rebindAdmissionSnapshot(old ActivationSnapshot) (ActivationSnapshot, error) {
	if old.InspectionAdmission != nil {
		if err := c.requireAdmissionBackend(old); err == nil {
			return cloneActivationSnapshot(old), nil
		}
		backend, ok := c.rules.(interface {
			PrepareRegisteredAdmission(domain.Config, uint64, M2CompileOptions, bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error)
		})
		if !ok {
			return ActivationSnapshot{}, domain.ErrProtectionUnsupported
		}
		next, _, _, err := backend.PrepareRegisteredAdmission(old.Config, old.Generation, old.M2Options, domain.UsesNetworkServices(old.Config))
		if err != nil {
			return ActivationSnapshot{}, err
		}
		if next.InspectionAdmission == nil {
			return ActivationSnapshot{}, errors.New("rebind lost composed Admission")
		}
		if old.WebArtifacts != nil {
			copy := *old.WebArtifacts
			next.WebArtifacts = &copy
		}
		if old.ProxyArtifacts != nil {
			copy := *old.ProxyArtifacts
			next.ProxyArtifacts = &copy
		}
		next.ArtifactHash, err = activationArtifactHash(next)
		return next, err
	}
	if old.AdmissionPlan == nil {
		return old, nil
	}
	backend, ok := c.rules.(AdmissionActivationBackend)
	if !ok {
		return ActivationSnapshot{}, domain.ErrProtectionUnsupported
	}
	r, ready := backend.AdmissionReservation()
	if !ready {
		return ActivationSnapshot{}, domain.ErrProtectionUnsupported
	}
	if sameAdmissionReservation(r, old.AdmissionPlan.Reservation) {
		return old, nil
	}
	next, _, _, err := PrepareAdmissionActivation(old.Config, old.Generation, old.M2Options, r, domain.UsesNetworkServices(old.Config))
	if err != nil {
		return ActivationSnapshot{}, err
	}
	if old.WebArtifacts != nil {
		copy := *old.WebArtifacts
		next.WebArtifacts = &copy
	}
	if old.ProxyArtifacts != nil {
		copy := *old.ProxyArtifacts
		next.ProxyArtifacts = &copy
	}
	next.ArtifactHash, err = activationArtifactHash(next)
	return next, err
}

// RebindAdmissionForRecovery validates the saved artifact before compiling its
// unchanged config and generation against the registered local reservation.
// The caller must persist the returned snapshot in its recovery journal.
func (c *Controller) RebindAdmissionForRecovery(ctx context.Context, saved ActivationSnapshot) (ActivationSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ActivationSnapshot{}, err
	}
	if _, err := CompileActivationSnapshot(saved); err != nil {
		return ActivationSnapshot{}, err
	}
	return c.rebindAdmissionSnapshot(saved)
}
