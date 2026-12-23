package dataplane

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// Registration is supplied by trusted assembly, never Candidate configuration.
type ComposedAdmissionRegistration struct {
	Priority int
	Proof    string
}

type ComposedAdmissionActivationBackend interface {
	ValidateComposedAdmissionRegistration(InspectionPlacementSnapshot) error
	PreflightComposedAdmission(context.Context, *ComposedAdmissionArtifact) error
}

func (n *NftRunner) ComposedAdmissionRegistered() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.composedAdmissionRegistration != nil
}

// PrepareRegisteredAdmission performs no I/O. Apply preflight rechecks the
// current platform before any mutation; this only compiles trusted registration.
func (n *NftRunner) PrepareRegisteredAdmission(c domain.Config, generation uint64, options M2CompileOptions, networkServices bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.admissionReservation == nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, domain.ErrProtectionUnsupported
	}
	inspection := false
	if c.Protection != nil && c.Protection.Admission != nil && c.Protection.Admission.Mode != "OFF" {
		for _, rule := range c.Protection.Admission.Rules {
			if rule.Target == "INSPECTION" {
				inspection = true
			}
		}
	}
	if !inspection {
		return PrepareAdmissionActivation(c, generation, options, *n.admissionReservation, networkServices)
	}
	reg := n.composedAdmissionRegistration
	if reg == nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, domain.ErrProtectionUnsupported
	}
	p, err := compileAdmissionComposition(c, generation, *n.admissionReservation, reg.Priority, reg.Proof, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: networkServices})
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	return composedActivationFromPlan(c, generation, options, *n.admissionReservation, reg.Priority, reg.Proof, networkServices, p)
}

func (n *NftRunner) CompileRegisteredAdmissionProgram(c domain.Config, generation uint64, caps connectivity.Capabilities) (connectivity.Program, error) {
	_, _, _, err := n.PrepareRegisteredAdmission(c, generation, M2CompileOptions{}, caps.NetworkServices)
	if err != nil {
		return connectivity.Program{}, err
	}
	return connectivity.CompileForCapabilities(admissionLegacyProjection(c), generation, caps)
}

// CounterPlan is non-executable decoding metadata. Schema zero prevents this
// combined projection from being accepted by the legacy table renderer.
func (a ComposedAdmissionArtifact) CounterPlan() (AdmissionPlan, error) {
	p, err := a.Compile()
	if err != nil {
		return AdmissionPlan{}, err
	}
	plan := composedCounterReader(nil, p).plan.Clone()
	plan.SchemaVersion = 0
	return plan, nil
}

func (n *NftRunner) ReadComposedAdmissionSample(ctx context.Context, a *ComposedAdmissionArtifact) ([]domain.AdmissionStatistics, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := n.lockAdmissionRead(ctx); err != nil {
		return nil, err
	}
	defer n.mu.RUnlock()
	if err := n.verifyComposedLocked(ctx, a); err != nil {
		return nil, err
	}
	p, err := a.Compile()
	if err != nil {
		return nil, err
	}
	raw, id, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return nil, err
	}
	state, err := admissionStaticDigest(raw)
	if err != nil || state != n.admissionStaticState || id != p.Identity() {
		return nil, errors.New("composed admission changed during telemetry read")
	}
	return composedCounterReader(raw, p).ReadAll(ctx)
}

func (n *NftRunner) ValidateComposedAdmissionRegistration(s InspectionPlacementSnapshot) error {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.admissionReservation == nil || n.composedAdmissionRegistration == nil {
		return domain.ErrProtectionUnsupported
	}
	if !sameAdmissionReservation(s.Reservation, *n.admissionReservation) || s.Priority != n.composedAdmissionRegistration.Priority || s.Proof != n.composedAdmissionRegistration.Proof {
		return errors.New("composed admission registration mismatch")
	}
	return nil
}

func (n *NftRunner) PreflightComposedAdmission(ctx context.Context, a *ComposedAdmissionArtifact) error {
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, err := n.composedTransactionLocked(ctx, a)
	return err
}

func (n *NftRunner) RegisterComposedAdmission(ctx context.Context, registration ComposedAdmissionRegistration) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.admissionReservation == nil || registration.Priority <= 0 || registration.Priority >= 10 || !admissionHash.MatchString(registration.Proof) {
		return domain.ErrProtectionUnsupported
	}
	if n.composedAdmissionRegistration != nil {
		if *n.composedAdmissionRegistration == registration {
			return nil
		}
		return errors.New("composed admission registration is immutable")
	}
	if err := n.checkAdmissionPlatform(ctx, *n.admissionReservation); err != nil {
		return err
	}
	v, err := CollectProtectionInventory(ctx, ExecProtectionInventoryProbe{NftBinary: n.Binary}, time.Now())
	if err != nil {
		return err
	}
	for _, h := range v.Hooks {
		if (h.Family == "inet" || h.Family == "ip" || h.Family == "ip6") && h.Hook == "forward" && h.Priority == registration.Priority {
			return errors.New("composed admission registration requires a vacant hook")
		}
	}
	n.composedAdmissionRegistration = &registration
	return nil
}

// RegisterComposedAdmissionRecovery authorizes replacement, never trust/reuse,
// of the journaled owned table after process restart. The caller must load and
// authenticate the historical ActivationSnapshot before providing its artifact.
// No counters are published READY until activation rewrites and reads back it.
func (n *NftRunner) RegisterComposedAdmissionRecovery(ctx context.Context, registration ComposedAdmissionRegistration, a *ComposedAdmissionArtifact) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if a == nil || n.admissionReservation == nil || n.composedAdmissionRegistration != nil {
		return domain.ErrProtectionUnsupported
	}
	if registration.Priority != a.Placement.Priority || registration.Proof != a.Placement.Proof || !sameAdmissionReservation(*n.admissionReservation, a.Placement.Reservation) {
		return errors.New("recovery registration differs from historical artifact")
	}
	p, err := a.Compile()
	if err != nil {
		return err
	}
	if err = n.checkAdmissionPlatform(ctx, *n.admissionReservation); err != nil {
		return err
	}
	raw, id, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return err
	}
	if id != p.Identity() {
		return errors.New("live admission differs from recovery artifact")
	}
	if _, err = composedCounterReader(raw, p).ReadAll(ctx); err != nil {
		return err
	}
	// The ordinary preflight below still rejects every foreign hook, offload
	// change and platform mismatch. Restore fields if preflight fails.
	n.composedAdmissionRegistration = &registration
	n.composedRecoveryIdentity = id
	if _, err = n.composedPreflightLocked(ctx, a); err != nil {
		n.composedAdmissionRegistration = nil
		n.composedRecoveryIdentity = ""
		return err
	}
	return nil
}

func (n *NftRunner) composedPreflightLocked(ctx context.Context, a *ComposedAdmissionArtifact) (*AdmissionComposition, error) {
	if a == nil || n.admissionReservation == nil || n.composedAdmissionRegistration == nil {
		return nil, domain.ErrProtectionUnsupported
	}
	s := a.Placement
	if !sameAdmissionReservation(s.Reservation, *n.admissionReservation) || s.Priority != n.composedAdmissionRegistration.Priority || s.Proof != n.composedAdmissionRegistration.Proof {
		return nil, errors.New("composed admission registration mismatch")
	}
	p, err := a.Compile()
	if err != nil {
		return nil, err
	}
	v, err := CollectProtectionInventory(ctx, ExecProtectionInventoryProbe{NftBinary: n.Binary}, time.Now())
	if err != nil {
		return nil, err
	}
	// Only a previously verified exact owned table can occupy our hook during
	// reapply. Names or comments alone never authorize ignoring an occupied slot.
	filtered := make([]ProtectionHook, 0, len(v.Hooks))
	for _, h := range v.Hooks {
		if h.Family == "inet" && h.Table == AdmissionTableName && h.Name == "ins_forward" && h.Hook == "forward" && h.Priority == s.Priority && h.Kind == "chain" {
			raw, id, err := n.readOwnedAdmissionLocked(ctx)
			if err != nil {
				return nil, err
			}
			state, err := admissionStaticDigest(raw)
			recoveryReplacement := n.admissionStaticState == "" && n.composedRecoveryIdentity != "" && id == n.composedRecoveryIdentity
			if err != nil || state == "" || state != n.admissionStaticState && !recoveryReplacement {
				return nil, errors.New("unverified occupied inspection hook")
			}
			continue
		}
		filtered = append(filtered, h)
	}
	v.Hooks = filtered
	_, err = PrepareInspectionAdmissionPlacement(a.Config, s.Generation, v, s.Reservation, s.Priority, s.Proof, connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: domain.UsesNetworkServices(a.Config)})
	return p, err
}

func (n *NftRunner) composedTransactionLocked(ctx context.Context, a *ComposedAdmissionArtifact) (string, error) {
	p, err := n.composedPreflightLocked(ctx, a)
	if err != nil {
		return "", err
	}
	script, err := p.Render()
	if err != nil {
		return "", err
	}
	exists, err := n.tableExists(ctx, AdmissionTableName)
	if err != nil || !exists {
		return script, err
	}
	raw, identity, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return "", err
	}
	state, err := admissionStaticDigest(raw)
	if err != nil {
		return "", err
	}
	if identity == p.Identity() && state != "" && state == n.admissionStaticState {
		return "", nil
	}
	return "delete table inet " + AdmissionTableName + "\n" + script, nil
}

func composedCounterReader(raw []byte, p *AdmissionComposition) *AdmissionKernelReader {
	plan := p.inspection.chains.buckets.Clone()
	for i := range plan.Rules {
		plan.Rules[i].Rule.Target = "INSPECTION"
		plan.Rules[i].Rule.AlgorithmID = AdmissionInspectionAlgorithm
	}
	if p.base != nil {
		plan.Rules = append(plan.Rules, p.base.Clone().Rules...)
	}
	plan.Digest = p.Identity()
	return &AdmissionKernelReader{reader: admissionRawTable(raw), plan: plan}
}

func (n *NftRunner) recordComposedReadbackLocked(ctx context.Context, a *ComposedAdmissionArtifact) error {
	p, err := a.Compile()
	if err != nil {
		return err
	}
	raw, id, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return err
	}
	if id != p.Identity() {
		return errors.New("composed admission readback identity mismatch")
	}
	if _, err = composedCounterReader(raw, p).ReadAll(ctx); err != nil {
		return err
	}
	n.admissionStaticState, err = admissionStaticDigest(raw)
	if err == nil {
		n.composedRecoveryIdentity = ""
	}
	return err
}

func (n *NftRunner) verifyComposedLocked(ctx context.Context, a *ComposedAdmissionArtifact) error {
	p, err := n.composedPreflightLocked(ctx, a)
	if err != nil {
		return err
	}
	raw, id, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return err
	}
	state, err := admissionStaticDigest(raw)
	if err != nil {
		return err
	}
	if id != p.Identity() || state == "" || state != n.admissionStaticState {
		return errors.New("composed admission static state drift")
	}
	return nil
}
