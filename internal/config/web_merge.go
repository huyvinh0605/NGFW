package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/kltngfw/ngfw/internal/domain"
)

// Presence is read from raw JSON before decoding. Empty/ABSENT means the editor
// does not own that extension, not permission to remove its current value.
type WebWriteMask struct {
	SchemaVersion           uint16
	ExpectedCandidateDigest string
	ExpectedWebDigest       string
	GatePresence            string
	BackendPresence         string
	ConfigPresence          string
	ProfilePresence         map[string]string
}

func WebInspectionDigest(c domain.Config) string {
	var gate *domain.RequestGateConfig
	if c.RequestGate != nil && (c.RequestGate.Backend != "" || c.RequestGate.WebInspection != nil) {
		copy := *c.RequestGate
		copy.WebInspection = domain.CloneWebConfig(c.RequestGate.WebInspection)
		gate = &copy
	}
	profiles := map[string]domain.RequestGateProfile{}
	for _, p := range c.Profiles {
		if p.RequestGate != nil && p.RequestGate.WebProfileID != "" {
			profiles[p.ID] = *p.RequestGate
		}
	}
	data, _ := json.Marshal(struct {
		Gate     *domain.RequestGateConfig            `json:"gate"`
		Profiles map[string]domain.RequestGateProfile `json:"profiles"`
	}{gate, profiles})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func webPresenceValid(v string) bool { return v == "" || v == "ABSENT" || v == "SET" || v == "CLEAR" }

func MergeWebCandidate(base, incoming domain.Config, mask WebWriteMask) (domain.Config, error) {
	if mask.SchemaVersion > 1 || !webPresenceValid(mask.GatePresence) || !webPresenceValid(mask.BackendPresence) || !webPresenceValid(mask.ConfigPresence) {
		return domain.Config{}, domain.ErrWebConflict
	}
	if mask.ExpectedCandidateDigest != "" && mask.ExpectedCandidateDigest != configDigest(base) {
		return domain.Config{}, ErrCandidateConflict
	}
	out := cloneConfig(incoming)
	priorGate := base.RequestGate
	baseHasWeb := priorGate != nil && (priorGate.Backend != "" || priorGate.WebInspection != nil)
	if out.RequestGate == nil {
		if baseHasWeb && (mask.GatePresence == "" || mask.GatePresence == "ABSENT") {
			copy := *priorGate
			copy.WebInspection = domain.CloneWebConfig(priorGate.WebInspection)
			out.RequestGate = &copy
		} else if mask.GatePresence == "SET" {
			return domain.Config{}, domain.ErrWebConflict
		}
	} else {
		if mask.GatePresence == "CLEAR" {
			return domain.Config{}, domain.ErrWebConflict
		}
		if mask.BackendPresence == "CLEAR" && out.RequestGate.Backend != "" || mask.BackendPresence == "SET" && out.RequestGate.Backend == "" {
			return domain.Config{}, domain.ErrWebConflict
		}
		if priorGate != nil {
			if mask.BackendPresence == "" || mask.BackendPresence == "ABSENT" {
				out.RequestGate.Backend = priorGate.Backend
			}
			if mask.ConfigPresence == "" || mask.ConfigPresence == "ABSENT" {
				out.RequestGate.WebInspection = domain.CloneWebConfig(priorGate.WebInspection)
			}
		}
		if mask.ConfigPresence == "CLEAR" && out.RequestGate.WebInspection != nil || mask.ConfigPresence == "SET" && out.RequestGate.WebInspection == nil {
			return domain.Config{}, domain.ErrWebConflict
		}
	}
	prior := map[string]*domain.RequestGateProfile{}
	for _, p := range base.Profiles {
		if _, ok := prior[p.ID]; ok && (domain.HasWebExtension(base) || domain.HasWebExtension(out)) {
			return domain.Config{}, domain.ErrWebConflict
		}
		prior[p.ID] = p.RequestGate
	}
	seen := map[string]bool{}
	for i, p := range out.Profiles {
		if seen[p.ID] && (domain.HasWebExtension(base) || domain.HasWebExtension(out)) {
			return domain.Config{}, domain.ErrWebConflict
		}
		seen[p.ID] = true
		previous := prior[p.ID]
		switch mask.ProfilePresence[p.ID] {
		case "", "ABSENT":
			if previous != nil && previous.WebProfileID != "" {
				if p.RequestGate == nil {
					copy := *previous
					out.Profiles[i].RequestGate = &copy
				} else {
					out.Profiles[i].RequestGate.WebProfileID = previous.WebProfileID
				}
			}
		case "SET":
			if p.RequestGate == nil || p.RequestGate.WebProfileID == "" {
				return domain.Config{}, domain.ErrWebConflict
			}
		case "CLEAR":
			if p.RequestGate != nil && p.RequestGate.WebProfileID != "" {
				return domain.Config{}, domain.ErrWebConflict
			}
		default:
			return domain.Config{}, domain.ErrWebConflict
		}
	}
	for id, p := range prior {
		if p != nil && p.WebProfileID != "" && !seen[id] && mask.ProfilePresence[id] != "DELETE" {
			return domain.Config{}, domain.ErrWebConflict
		}
	}
	if WebInspectionDigest(base) != WebInspectionDigest(out) &&
		(mask.SchemaVersion != 1 || mask.ExpectedCandidateDigest != configDigest(base) || mask.ExpectedWebDigest != WebInspectionDigest(base)) {
		return domain.Config{}, domain.ErrWebConflict
	}
	return out, nil
}
