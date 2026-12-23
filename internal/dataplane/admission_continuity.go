package dataplane

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// A bounded readback receipt, not a connection checkpoint. It contains no flow
// identities/counts and cannot restore a deleted connlimit list. The platform
// digest includes boot/netns identity; the static digest includes object handles.
type admissionContinuity struct {
	Schema   uint16 `json:"schema"`
	Platform string `json:"platform"`
	Plan     string `json:"plan"`
	Static   string `json:"static"`
}

// Trusted assembly supplies this path, never Candidate/API. Legacy backends
// remain unchanged. A missing receipt means recreate with a new public epoch.
func (n *NftRunner) ConfigureAdmissionContinuity(path string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.admissionReservation == nil || n.admissionReservation.ID != AdmissionStockCombinedAlgorithm {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil || path == "" {
		return errors.New("invalid Admission continuity path")
	}
	if n.admissionContinuityPath != "" && n.admissionContinuityPath != abs {
		return errors.New("Admission continuity path is immutable")
	}
	// Reuse deployment ownership checks for all ancestors. No state is trusted
	// if a non-root writer can replace it or a path component is a symlink.
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("noncanonical Admission continuity directory")
		}
		if err := checkAdmissionFileOwner(info); err != nil {
			return err
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	if _, err := readAdmissionDeploymentFile(abs, 4096); err != nil && !os.IsNotExist(err) {
		return err
	}
	n.admissionContinuityPath = abs
	return nil
}

func (n *NftRunner) matchingAdmissionContinuity(p *AdmissionPlan, state string) bool {
	if p == nil || n.admissionContinuityPath == "" || state == "" {
		return false
	}
	raw, err := readAdmissionDeploymentFile(n.admissionContinuityPath, 4096)
	if err != nil {
		return false
	}
	var receipt admissionContinuity
	if json.Unmarshal(raw, &receipt) != nil {
		return false
	}
	return receipt.Schema == 1 && receipt.Platform == p.Reservation.PlatformDigest && receipt.Plan == p.Digest && receipt.Static == state
}

func (n *NftRunner) persistAdmissionContinuity(p *AdmissionPlan) error {
	if n.admissionContinuityPath == "" {
		return nil
	}
	receipt := admissionContinuity{Schema: 1}
	if p != nil {
		receipt.Platform, receipt.Plan, receipt.Static = p.Reservation.PlatformDigest, p.Digest, n.admissionStaticState
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeAtomic(n.admissionContinuityPath, raw, 0600)
}
