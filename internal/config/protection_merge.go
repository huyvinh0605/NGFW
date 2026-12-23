package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/kltngfw/ngfw/internal/domain"
)

var ErrCandidateConflict = errors.New("candidate changed; reload before saving")
var ErrProtectionConflict = errors.New("protection extension change requires matching schema and digests")

// CloneConfig exposes the same detached snapshot contract used by Manager.
func CloneConfig(c domain.Config) domain.Config { return cloneConfig(c) }

type ProtectionWriteIntent struct {
	Web                      WebWriteMask
	SchemaVersion            uint16
	ExpectedCandidateDigest  string
	ExpectedProtectionDigest string
	ProtectionPresent        bool
	ClearProtection          bool
	ProfilePresence          map[string]string // ABSENT, SET, CLEAR, DELETE; keyed by stable ID.
}

// CandidateSnapshot returns the draft and its digest under the same lock.
func (m *Manager) CandidateSnapshot() (domain.Config, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfig(m.candidate), configDigest(m.candidate)
}

func (m *Manager) RunningSnapshot() (domain.Config, domain.ConfigVersion) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneConfig(m.running), m.version
}

// TryRunningSnapshot is for optional telemetry only. Native activation owns
// activationMu while applying/persisting, and mu only when publishing memory.
// Status must neither wait for either lock nor report the old snapshot as ready.
// False means publication is in progress, never an empty Running config.
func (m *Manager) TryRunningSnapshot() (domain.Config, domain.ConfigVersion, bool) {
	if !m.activationMu.TryLock() {
		return domain.Config{}, domain.ConfigVersion{}, false
	}
	defer m.activationMu.Unlock()
	if !m.mu.TryRLock() {
		return domain.Config{}, domain.ConfigVersion{}, false
	}
	defer m.mu.RUnlock()
	return cloneConfig(m.running), m.version, true
}

// SetCandidateIfCurrent preserves the two existing draft-validation policies.
// requireValid=false deliberately persists structurally invalid drafts, as
// SetCandidate does. A conflict or storage error never mutates memory.
func (m *Manager) SetCandidateIfCurrent(c domain.Config, expectedDigest string, requireValid bool) ([]string, error) {
	normalized, errs := normalizeCandidateServices(c)
	if len(errs) == 0 {
		c = normalized
	}
	errs = append(errs, m.validator.Validate(c)...)
	m.mu.Lock()
	defer m.mu.Unlock()
	if expectedDigest == "" || configDigest(m.candidate) != expectedDigest {
		return nil, ErrCandidateConflict
	}
	if requireValid && len(errs) != 0 {
		return errs, nil
	}
	if err := m.persistEditorLocked(c, m.running, m.version); err != nil {
		return nil, fmt.Errorf("persist candidate: %w", err)
	}
	m.candidate = cloneConfig(c)
	m.validation = candidateValidation{}
	return errs, nil
}

func ProtectionDigest(c domain.Config) string {
	profiles := map[string]*domain.FlowMLProfile{}
	for _, p := range c.Profiles {
		if p.FlowML != nil {
			profiles[p.ID] = p.FlowML
		}
	}
	b, _ := json.Marshal(struct {
		Protection *domain.ProtectionConfig         `json:"protection"`
		Profiles   map[string]*domain.FlowMLProfile `json:"profiles"`
	}{c.Protection, profiles})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func MergeProtectionWrite(base, incoming domain.Config, intent ProtectionWriteIntent) (domain.Config, error) {
	if intent.SchemaVersion > 1 {
		return domain.Config{}, ErrProtectionConflict
	}
	if intent.ExpectedCandidateDigest != "" && intent.ExpectedCandidateDigest != configDigest(base) {
		return domain.Config{}, ErrCandidateConflict
	}
	out := cloneConfig(incoming)
	changed := false
	if !intent.ProtectionPresent {
		out.Protection = domain.CloneProtectionConfig(base.Protection)
	} else {
		if incoming.Protection == nil && !intent.ClearProtection {
			return domain.Config{}, ErrProtectionConflict
		}
		changed = !reflect.DeepEqual(base.Protection, incoming.Protection)
	}
	prior := map[string]*domain.FlowMLProfile{}
	for _, p := range base.Profiles {
		if _, exists := prior[p.ID]; exists {
			return domain.Config{}, errors.New("ambiguous duplicate profile id")
		}
		prior[p.ID] = p.FlowML
	}
	seen := map[string]bool{}
	for i, p := range out.Profiles {
		if seen[p.ID] {
			return domain.Config{}, errors.New("ambiguous duplicate profile id")
		}
		seen[p.ID] = true
		switch intent.ProfilePresence[p.ID] {
		case "", "ABSENT":
			out.Profiles[i].FlowML = domain.CloneFlowMLProfile(prior[p.ID])
		case "SET":
			if p.FlowML == nil {
				return domain.Config{}, ErrProtectionConflict
			}
			changed = changed || !reflect.DeepEqual(prior[p.ID], p.FlowML)
		case "CLEAR":
			if p.FlowML != nil {
				return domain.Config{}, ErrProtectionConflict
			}
			changed = changed || prior[p.ID] != nil
		default:
			return domain.Config{}, ErrProtectionConflict
		}
	}
	for id, value := range prior {
		if value != nil && !seen[id] {
			if intent.ProfilePresence[id] != "DELETE" {
				return domain.Config{}, ErrProtectionConflict
			}
			changed = true
		}
	}
	if changed && (intent.SchemaVersion != 1 || intent.ExpectedCandidateDigest != configDigest(base) || intent.ExpectedProtectionDigest != ProtectionDigest(base)) {
		return domain.Config{}, ErrProtectionConflict
	}
	return MergeWebCandidate(base, out, intent.Web)
}
