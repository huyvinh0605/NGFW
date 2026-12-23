package dataplane

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

// The additional opt-in does not change legacy deployment schemas. Proof is
// operator-managed and bound to the exact engine, base reservation and platform.
type ComposedAdmissionDeployment struct {
	SchemaVersion uint16 `json:"schema_version"`
	Priority      int    `json:"priority"`
	ProofFile     string `json:"proof_file"`
	ProofSHA256   string `json:"proof_sha256"`
}
type ComposedAdmissionDeploymentProof struct {
	SchemaVersion   uint16 `json:"schema_version"`
	Priority        int    `json:"priority"`
	BaseProofSHA256 string `json:"base_proof_sha256"`
	EngineSHA256    string `json:"engine_sha256"`
	Kernel          string `json:"kernel"`
	NftVersion      string `json:"nft_version"`
	LogFile         string `json:"log_file"`
	LogSHA256       string `json:"log_sha256"`
}
type ComposedAdmissionAcceptanceLog struct {
	SchemaVersion     uint16            `json:"schema_version"`
	TestBinarySHA256  string            `json:"test_binary_sha256"`
	SourceDeltaSHA256 string            `json:"source_delta_sha256"`
	Cases             map[string]string `json:"cases"`
}

var composedAdmissionRequiredCases = []string{"selected-policy-nat-exclusions", "mixed-packet-byte-observe-enforce", "atomic-failure-preserves-state", "exact-reapply-preserves-incarnation", "controller-compensation", "unfinished-journal-recovery", "cold-adapter-replacement", "telemetry-scope-and-staleness", "off-removes-owned-table"}

func validateComposedDeployment(m ComposedAdmissionDeployment, p ComposedAdmissionDeploymentProof, log ComposedAdmissionAcceptanceLog, r AdmissionReservation, v ProtectionInventory, engineHash string) error {
	if m.SchemaVersion != 1 || p.SchemaVersion != 1 || log.SchemaVersion != 1 || m.Priority <= 0 || m.Priority >= 10 || p.Priority != m.Priority || p.BaseProofSHA256 != r.ProofDigest || p.EngineSHA256 != engineHash || p.Kernel != v.Kernel || p.NftVersion != v.NftVersion {
		return errors.New("composed Admission deployment identity mismatch")
	}
	if !admissionHash.MatchString(engineHash) || !admissionHash.MatchString(log.TestBinarySHA256) || !admissionHash.MatchString(log.SourceDeltaSHA256) {
		return errors.New("missing composed Admission artifact provenance")
	}
	for _, name := range composedAdmissionRequiredCases {
		if log.Cases[name] != "PASS" {
			return errors.New("incomplete composed Admission acceptance: " + name)
		}
	}
	return nil
}

func LoadComposedAdmissionDeployment(ctx context.Context, path, executable string, r AdmissionReservation, probe ProtectionInventoryProbe) (ComposedAdmissionRegistration, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !filepath.IsAbs(executable) {
		return ComposedAdmissionRegistration{}, errors.New("absolute composed deployment paths required")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var m ComposedAdmissionDeployment
	raw, err := readAdmissionDeploymentFile(path, 32<<10)
	if err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if err = decodeAdmissionDeployment(raw, &m); err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if !admissionSiblingFile(m.ProofFile) || !admissionHash.MatchString(m.ProofSHA256) {
		return ComposedAdmissionRegistration{}, errors.New("invalid composed proof reference")
	}
	proofRaw, err := readAdmissionDeploymentFile(filepath.Join(filepath.Dir(path), m.ProofFile), 32<<10)
	if err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if sha256Hex(proofRaw) != m.ProofSHA256 {
		return ComposedAdmissionRegistration{}, errors.New("composed proof hash mismatch")
	}
	var p ComposedAdmissionDeploymentProof
	if err = decodeAdmissionDeployment(proofRaw, &p); err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if !admissionSiblingFile(p.LogFile) || !admissionHash.MatchString(p.LogSHA256) {
		return ComposedAdmissionRegistration{}, errors.New("invalid composed acceptance log reference")
	}
	logRaw, err := readAdmissionDeploymentFile(filepath.Join(filepath.Dir(path), p.LogFile), 1<<20)
	if err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if sha256Hex(logRaw) != p.LogSHA256 {
		return ComposedAdmissionRegistration{}, errors.New("composed acceptance log hash mismatch")
	}
	var log ComposedAdmissionAcceptanceLog
	if err = decodeAdmissionDeployment(logRaw, &log); err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	hash, err := hashAdmissionExecutable(ctx, executable)
	if err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	v, err := CollectProtectionInventory(ctx, probe, time.Now())
	if err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	if err = validateComposedDeployment(m, p, log, r, v, hash); err != nil {
		return ComposedAdmissionRegistration{}, err
	}
	return ComposedAdmissionRegistration{Priority: m.Priority, Proof: m.ProofSHA256}, nil
}

// RegisterComposedAdmissionStartup matches a live table only against validated
// applied/previous/desired snapshots, since a crash may leave either generation.
func (n *NftRunner) RegisterComposedAdmissionStartup(ctx context.Context, reg ComposedAdmissionRegistration, statePath string) error {
	if err := n.RegisterComposedAdmission(ctx, reg); err == nil {
		return nil
	}
	applied, _, err := loadAppliedSnapshot(statePath)
	if err != nil {
		return err
	}
	journal, _, err := loadActivationState(statePath + ".activation")
	if err != nil {
		return err
	}
	candidates := []*ActivationSnapshot{applied.Snapshot, journal.PreviousSnapshot, journal.DesiredSnapshot}
	var bundles []RulesetBundle
	for _, s := range candidates {
		if s == nil {
			continue
		}
		b, err := CompileActivationSnapshot(*s)
		if err != nil {
			return err
		}
		bundles = append(bundles, b)
	}
	for _, b := range bundles {
		if b.ComposedAdmission == nil {
			continue
		}
		if err := n.RegisterComposedAdmissionRecovery(ctx, reg, b.ComposedAdmission); err == nil {
			return nil
		}
	}
	return errors.New("live composed Admission cannot be recovered from authenticated snapshots")
}
