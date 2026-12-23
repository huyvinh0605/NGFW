package dataplane

import (
	"errors"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// InspectionPlacementSnapshot stores compiler inputs, never raw nft. This
// recipe is not yet part of the activation journal; restoring it grants no
// permission to apply rules without current-platform preflight.
type InspectionPlacementSnapshot struct {
	SchemaVersion     uint16               `json:"schema_version"`
	Generation        uint64               `json:"generation"`
	Reservation       AdmissionReservation `json:"reservation"`
	Priority          int                  `json:"priority"`
	Proof             string               `json:"proof"`
	Identity          string               `json:"identity"`
	StaticRulesetHash string               `json:"static_ruleset_hash"`
}

func PrepareInspectionPlacementSnapshot(c domain.Config, generation uint64, v ProtectionInventory, r AdmissionReservation, priority int, proof string, caps connectivity.Capabilities) (InspectionPlacementSnapshot, error) {
	p, err := PrepareInspectionAdmissionPlacement(c, generation, v, r, priority, proof, caps)
	if err != nil {
		return InspectionPlacementSnapshot{}, err
	}
	if p == nil {
		return InspectionPlacementSnapshot{}, errors.New("inspection placement is disabled")
	}
	script, err := p.Render()
	if err != nil {
		return InspectionPlacementSnapshot{}, err
	}
	return InspectionPlacementSnapshot{SchemaVersion: 1, Generation: generation, Reservation: cloneAdmissionReservation(r), Priority: priority, Proof: proof, Identity: p.Identity(), StaticRulesetHash: sha256Hex([]byte(script))}, nil
}

// Restore revalidates configuration, generation, ownership and current platform
// before accepting a persisted recipe. It never borrows the target generation
// or current config when restoring an older generation during compensation.
func (s InspectionPlacementSnapshot) Restore(c domain.Config, v ProtectionInventory, caps connectivity.Capabilities) (*InspectionAdmissionPlacement, error) {
	if s.SchemaVersion != 1 || s.Generation == 0 || !admissionHash.MatchString(s.Identity) || !admissionHash.MatchString(s.StaticRulesetHash) {
		return nil, errors.New("invalid inspection placement snapshot")
	}
	p, err := PrepareInspectionAdmissionPlacement(c, s.Generation, v, s.Reservation, s.Priority, s.Proof, caps)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Identity() != s.Identity {
		return nil, errors.New("inspection snapshot differs from config, generation or reservation")
	}
	script, err := p.Render()
	if err != nil {
		return nil, err
	}
	if sha256Hex([]byte(script)) != s.StaticRulesetHash {
		return nil, errors.New("inspection snapshot compiled rules changed")
	}
	return p, nil
}
