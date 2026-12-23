package dataplane

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// InspectionAdmissionPlacement is a prepared value, not an installed backend.
// Keeping it separate prevents existing schema-1/2 snapshots from gaining a
// new hook implicitly. Deployment must authenticate proof before calling it.
type InspectionAdmissionPlacement struct {
	chains   *InspectionAdmissionChains
	priority int
	identity string
}

// PrepareInspectionAdmissionPlacement validates the current platform against
// the already registered early/tracked reservation, then reserves the interval
// after M1/M2 policy (0) and before M3 inspection (10). No default priority is
// chosen, and an occupied slot is refused regardless of the claiming owner.
func PrepareInspectionAdmissionPlacement(c domain.Config, generation uint64, inventory ProtectionInventory, reservation AdmissionReservation, priority int, proof string, caps connectivity.Capabilities) (*InspectionAdmissionPlacement, error) {
	if priority <= 0 || priority >= 10 || !admissionHash.MatchString(proof) {
		return nil, errors.New("inspection admission requires explicit priority between policy and M3 and proof digest")
	}
	current, err := ReserveTrackedAdmission(inventory, reservation.EarlyPriority, reservation.TrackedPriority, reservation.AllowedInterfaces, reservation.ExcludedInterfaces, reservation.ProofDigest)
	if reservation.ID == AdmissionStockCombinedAlgorithm {
		current, err = ReserveStockAdmission(inventory, reservation.EarlyPriority, reservation.TrackedPriority, reservation.AllowedInterfaces, reservation.ExcludedInterfaces, reservation.ProofDigest)
	}
	if err != nil {
		return nil, err
	}
	if !sameAdmissionReservation(current, reservation) {
		return nil, errors.New("inspection admission reservation belongs to another platform")
	}
	for _, hook := range inventory.Hooks {
		if (hook.Family == "ip" || hook.Family == "ip6" || hook.Family == "inet") && hook.Hook == "forward" && hook.Priority == priority {
			return nil, errors.New("inspection admission hook priority is occupied")
		}
	}
	return compileInspectionAdmissionPlacement(c, generation, reservation, priority, proof, caps)
}

// Pure recompilation authenticates historical journal inputs without treating
// historical inventory as current deployment authorization.
func compileInspectionAdmissionPlacement(c domain.Config, generation uint64, reservation AdmissionReservation, priority int, proof string, caps connectivity.Capabilities) (*InspectionAdmissionPlacement, error) {
	if priority <= 0 || priority >= 10 || !admissionHash.MatchString(proof) {
		return nil, errors.New("invalid inspection placement priority or proof")
	}
	chains, err := CompileInspectionAdmissionChains(c, generation, reservation, caps)
	if err != nil || chains == nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Chains    string
		Priority  int
		Proof     string
		Platform  string
		Ownership string
	}{chains.Identity(), priority, proof, reservation.PlatformDigest, reservation.OwnershipDigest})
	if err != nil {
		return nil, err
	}
	return &InspectionAdmissionPlacement{chains: chains, priority: priority, identity: sha256Hex(raw)}, nil
}

func (p *InspectionAdmissionPlacement) Identity() string {
	if p == nil {
		return ""
	}
	return p.identity
}

// Render emits the prepared fragment for the owned Admission table. It does
// not run nft or bypass the controller's transaction/readback/recovery gates.
func (p *InspectionAdmissionPlacement) Render() (string, error) {
	if p == nil || p.priority <= 0 || p.priority >= 10 || !admissionHash.MatchString(p.identity) {
		return "", errors.New("invalid inspection placement")
	}
	chains, err := p.chains.Render()
	if err != nil {
		return "", err
	}
	return chains + fmt.Sprintf(" chain ins_forward {\n type filter hook forward priority %d; policy accept;\n jump ins_selector\n }\n", p.priority), nil
}
