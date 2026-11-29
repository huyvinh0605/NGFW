package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

// ActivationRecord is an outer WAL. It references the exact legacy snapshot;
// rollback never recompiles the old Config with a fresh mark epoch/generation.
type ActivationRecord struct {
	Schema             uint16                       `json:"schema"`
	Phase              string                       `json:"phase"`
	PreviousGeneration uint64                       `json:"previous_generation"`
	TargetGeneration   uint64                       `json:"target_generation"`
	PreviousConfig     domain.Config                `json:"previous_config"`
	TargetConfig       domain.Config                `json:"target_config"`
	PreviousDataplane  dataplane.ActivationSnapshot `json:"previous_dataplane"`
	TargetDataplane    dataplane.ActivationSnapshot `json:"target_dataplane"`
	Previous           []ns.Snapshot                `json:"previous"`
	Prepared           []ns.Prepared                `json:"prepared"`
	RouteClaims        []resources.RouteClaim       `json:"route_claims"`
	Completed          []string                     `json:"completed"`
	WrittenAt          time.Time                    `json:"written_at"`
	Ownership          ns.OwnershipPlan             `json:"ownership"`
	GuardPrevious      ns.Snapshot                  `json:"guard_previous"`
	GuardClosed        ns.Prepared                  `json:"guard_closed"`
	GuardTarget        ns.Prepared                  `json:"guard_target"`
	Receipts           []ns.ApplyReceipt            `json:"receipts,omitempty"`
	// PreviousPublished retains the original WAL when a failure after Running
	// publication is restored through a newer generation. At most one parent
	// is allowed. A crash before the restoration publishes must still recover
	// the published generation, whose transaction was not finalized yet.
	PreviousPublished *ActivationRecord `json:"previous_published,omitempty"`
}
type journalEnvelope struct {
	Record json.RawMessage `json:"record"`
	SHA256 string          `json:"sha256"`
}
type Journal struct {
	Path string
	mu   sync.Mutex
}

func (j *Journal) Save(record ActivationRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := validateRecord(record); e != nil {
		return e
	}
	raw, e := json.Marshal(record)
	if e != nil {
		return e
	}
	if len(raw) > 8<<20 {
		return errors.New("M5_OUTPUT_LIMIT: activation record")
	}
	body, e := json.Marshal(journalEnvelope{Record: raw, SHA256: Digest(raw)})
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(j.Path), 0700); e != nil {
		return e
	}
	return AtomicPrivate(j.Path, body)
}

// Load is the sole bounded disabled-startup check; missing state is a no-op.
func (j *Journal) Load() (ActivationRecord, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	var record ActivationRecord
	if _, e := os.Lstat(j.Path); errors.Is(e, os.ErrNotExist) {
		return record, false, nil
	} else if e != nil {
		return record, false, e
	}
	data, e := ReadPrivate(j.Path, 9<<20, false)
	if e != nil {
		return record, true, e
	}
	var envelope journalEnvelope
	if e = json.Unmarshal(data, &envelope); e != nil || Digest(envelope.Record) != envelope.SHA256 {
		return record, true, errors.New("M5_RECOVERY_REQUIRED: corrupt activation journal")
	}
	if e = json.Unmarshal(envelope.Record, &record); e != nil {
		return record, true, errors.New("M5_RECOVERY_REQUIRED: invalid activation record")
	}
	if e = validateRecord(record); e != nil {
		return record, true, e
	}
	return record, true, nil
}
func (j *Journal) Clear() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := os.Remove(j.Path); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return syncDirectory(filepath.Dir(j.Path))
}
func validateRecord(r ActivationRecord) error {
	if p := r.PreviousPublished; p != nil {
		if p.PreviousPublished != nil || (p.Phase != "APPLIED" && p.Phase != "PUBLISHED" && p.Phase != "FINALIZED") ||
			p.TargetGeneration != r.PreviousGeneration || ns.ConfigDigest(p.TargetConfig) != ns.ConfigDigest(r.PreviousConfig) ||
			ns.ConfigDigest(p.PreviousConfig) != ns.ConfigDigest(r.TargetConfig) || p.TargetDataplane.Schema != r.PreviousDataplane.Schema ||
			p.TargetDataplane.ArtifactHash != r.PreviousDataplane.ArtifactHash || p.TargetDataplane.StaticRulesetHash != r.PreviousDataplane.StaticRulesetHash ||
			p.TargetGeneration == ^uint64(0) || r.TargetGeneration != p.TargetGeneration+1 {
			return errors.New("M5_RECOVERY_REQUIRED: invalid published restoration parent")
		}
		if e := validateRecord(*p); e != nil {
			return e
		}
	}
	if r.Schema != 1 || r.TargetGeneration == 0 || r.TargetGeneration <= r.PreviousGeneration || len(r.Prepared) > 3 || len(r.Previous) > 3 || len(r.Completed) > 24 || len(r.RouteClaims) > 4096 {
		return errors.New("M5_RECOVERY_REQUIRED: invalid activation bounds")
	}
	if len(r.Ownership.Previous) > 4096 || len(r.Ownership.Target) > 4096 || len(r.Ownership.Reserved) > 4096 || len(r.Receipts) > 3 {
		return errors.New("M5_RECOVERY_REQUIRED: invalid ownership bounds")
	}
	if r.Ownership.Schema != 0 || len(r.Prepared) > 0 {
		if e := ns.ValidateOwnershipTransition(r.Ownership, r.PreviousConfig, r.TargetConfig, r.PreviousGeneration, r.TargetGeneration); e != nil {
			return e
		}
	}
	if len(r.Prepared) > 0 {
		if len(r.Previous) != len(r.Prepared) || r.GuardClosed.Subsystem != "guard" || r.GuardTarget.Subsystem != "guard" || r.GuardPrevious.Subsystem != "guard" || uint64(r.GuardClosed.Generation) != r.TargetGeneration || uint64(r.GuardTarget.Generation) != r.TargetGeneration {
			return errors.New("M5_RECOVERY_REQUIRED: missing transaction guard")
		}
		for _, p := range append(append([]ns.Prepared{}, r.Prepared...), r.GuardClosed, r.GuardTarget) {
			if !validAdapterRefs(p.Digest, p.Artifacts) {
				return errors.New("M5_RECOVERY_REQUIRED: invalid prepared artifact")
			}
		}
		for _, s := range append(append([]ns.Snapshot{}, r.Previous...), r.GuardPrevious) {
			if !validAdapterRefs(s.Digest, s.Artifacts) {
				return errors.New("M5_RECOVERY_REQUIRED: invalid previous artifact")
			}
		}
		for _, p := range r.Prepared {
			if uint64(p.Generation) != r.TargetGeneration {
				return errors.New("M5_RECOVERY_REQUIRED: prepared generation mismatch")
			}
		}
	}
	switch r.Phase {
	case "PREPARED", "APPLYING", "QUIESCED", "RESERVED", "LEGACY_APPLIED", "EXTERNAL_APPLIED", "APPLIED", "PUBLISHED", "FINALIZED", "COMPENSATING", "RECOVERY_REQUIRED":
	default:
		return errors.New("M5_RECOVERY_REQUIRED: invalid phase")
	}
	if r.PreviousDataplane.Generation != r.PreviousGeneration || r.TargetDataplane.Generation != r.TargetGeneration {
		return errors.New("M5_RECOVERY_REQUIRED: mismatched snapshot generation")
	}
	for _, s := range []dataplane.ActivationSnapshot{r.PreviousDataplane, r.TargetDataplane} {
		if _, e := dataplane.CompileActivationSnapshot(s); e != nil {
			return errors.New("M5_RECOVERY_REQUIRED: invalid legacy snapshot")
		}
	}
	old, _ := json.Marshal(r.PreviousConfig)
	oldSnapshot, _ := json.Marshal(r.PreviousDataplane.Config)
	target, _ := json.Marshal(r.TargetConfig)
	targetSnapshot, _ := json.Marshal(r.TargetDataplane.Config)
	if Digest(old) != Digest(oldSnapshot) || Digest(target) != Digest(targetSnapshot) {
		return errors.New("M5_RECOVERY_REQUIRED: snapshot/config mismatch")
	}
	return nil
}
func validAdapterRefs(digest string, refs []ns.ArtifactRef) bool {
	if len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" || len(refs) > 16 {
		return false
	}
	for _, r := range refs {
		if !artifactPath.MatchString(r.RelativePath) || !strings.HasPrefix(r.RelativePath, r.SHA256+".") || len(r.SHA256) != 64 || r.Size < 0 || r.Size > MaxArtifactBytes {
			return false
		}
	}
	return true
}
