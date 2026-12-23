package dataplane

import (
	"errors"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

const ComposedAdmissionActivationSnapshotSchema = 6

// ComposedAdmissionArtifact persists compiler inputs, never executable nft.
// Runtime assembly must explicitly support schema 6 before accepting it.
type ComposedAdmissionArtifact struct {
	Config    domain.Config               `json:"config"`
	Placement InspectionPlacementSnapshot `json:"placement"`
	TableHash string                      `json:"table_hash"`
}

func (a ComposedAdmissionArtifact) Compile() (*AdmissionComposition, error) {
	s := a.Placement
	if s.SchemaVersion != 1 || !admissionHash.MatchString(a.TableHash) {
		return nil, errors.New("invalid composed admission artifact")
	}
	caps := connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: domain.UsesNetworkServices(a.Config)}
	p, err := compileAdmissionComposition(a.Config, s.Generation, s.Reservation, s.Priority, s.Proof, caps)
	if err != nil {
		return nil, err
	}
	if p == nil || p.inspection.Identity() != s.Identity {
		return nil, errors.New("composed admission placement identity mismatch")
	}
	fragment, err := p.inspection.Render()
	if err != nil || sha256Hex([]byte(fragment)) != s.StaticRulesetHash {
		return nil, errors.New("composed admission placement output mismatch")
	}
	table, err := p.Render()
	if err != nil || sha256Hex([]byte(table)) != a.TableHash {
		return nil, errors.New("composed admission table output mismatch")
	}
	return p, nil
}

func PrepareComposedAdmissionActivation(c domain.Config, generation uint64, options M2CompileOptions, inventory ProtectionInventory, r AdmissionReservation, priority int, proof string, networkServices bool) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	caps := connectivity.Capabilities{Inspection: true, RequestGate: true, NetworkServices: networkServices}
	p, err := PrepareAdmissionComposition(c, generation, inventory, r, priority, proof, caps)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	return composedActivationFromPlan(c, generation, options, r, priority, proof, networkServices, p)
}

func composedActivationFromPlan(c domain.Config, generation uint64, options M2CompileOptions, r AdmissionReservation, priority int, proof string, networkServices bool, p *AdmissionComposition) (ActivationSnapshot, connectivity.Program, RulesetBundle, error) {
	if p == nil {
		return prepareActivation(c, generation, options, networkServices, ActivationSnapshotSchema)
	}
	fragment, err := p.inspection.Render()
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	placement := InspectionPlacementSnapshot{SchemaVersion: 1, Generation: generation, Reservation: cloneAdmissionReservation(r), Priority: priority, Proof: proof, Identity: p.inspection.Identity(), StaticRulesetHash: sha256Hex([]byte(fragment))}
	s, program, bundle, err := prepareActivation(admissionLegacyProjection(c), generation, options, networkServices, ActivationSnapshotSchema)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	s.Config, err = cloneActivationConfig(c)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	table, err := p.Render()
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	s.Schema = ComposedAdmissionActivationSnapshotSchema
	s.InspectionAdmission = &placement
	configCopy, err := cloneActivationConfig(c)
	if err != nil {
		return ActivationSnapshot{}, connectivity.Program{}, RulesetBundle{}, err
	}
	bundlePlacement := placement
	bundlePlacement.Reservation = cloneAdmissionReservation(placement.Reservation)
	bundle.ComposedAdmission = &ComposedAdmissionArtifact{Config: configCopy, Placement: bundlePlacement, TableHash: sha256Hex([]byte(table))}
	s.ArtifactHash, err = activationArtifactHash(s)
	if err == nil {
		s.StaticRulesetHash, err = rulesetBundleHash(bundle)
	}
	return s, program, bundle, err
}
