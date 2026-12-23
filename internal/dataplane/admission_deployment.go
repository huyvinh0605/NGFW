package dataplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Deployment metadata is local operator input, separate from configuration.
// Evidence hashes bind a reviewed functional run to the exact engine binary.
// They are integrity checks, not a claim of physical-NIC performance acceptance.
type AdmissionDeployment struct {
	SchemaVersion      uint16   `json:"schema_version"`
	AlgorithmID        string   `json:"algorithm_id"`
	EarlyPriority      int      `json:"early_priority"`
	TrackedPriority    int      `json:"tracked_priority,omitempty"`
	AllowedInterfaces  []string `json:"allowed_interfaces"`
	ExcludedInterfaces []string `json:"excluded_interfaces"`
	ProofFile          string   `json:"proof_file"`
	ProofSHA256        string   `json:"proof_sha256"`
}

type AdmissionDeploymentProof struct {
	SchemaVersion     uint16 `json:"schema_version"`
	AlgorithmID       string `json:"algorithm_id"`
	Kernel            string `json:"kernel"`
	NftVersion        string `json:"nft_version"`
	EarlyPriority     int    `json:"early_priority"`
	TrackedPriority   int    `json:"tracked_priority,omitempty"`
	EngineSHA256      string `json:"engine_sha256"`
	TestBinarySHA256  string `json:"test_binary_sha256"`
	SourceDeltaSHA256 string `json:"source_delta_sha256"`
	Scope             string `json:"scope"`
	LogFile           string `json:"log_file"`
	LogSHA256         string `json:"log_sha256"`
}

var admissionProofCases = []string{
	"enforce-packet-burst-and-overlap", "observe-no-drop-and-stale-epoch", "byte-burst-L3-accounting",
	"rate-refills", "scope-excludes-management-loopback-and-control", "out-of-service",
	"fragments-count-reassembled-datagram", "fragment-byte-accounting", "SYN-retransmissions-are-packets-not-connections",
	"failed-atomic-replacement-preserves-live-bucket", "pre-DNAT-aggregate-across-clients", "admission-pass-does-not-bypass-later-drop",
	"disable-removes-only-owned-table", "coordinated-activation-and-recovery",
	"deployment-files-and-preflight",
}

// LoadAdmissionDeployment reads only. The caller explicitly opts in before
// constructing the controller, so schema-5 recovery cannot silently fall back
// to a legacy compiler. No interface or kernel configuration is changed here.
func LoadAdmissionDeployment(ctx context.Context, path, executable string, probe ProtectionInventoryProbe) (AdmissionReservation, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !filepath.IsAbs(executable) {
		return AdmissionReservation{}, errors.New("absolute Admission deployment and executable paths required")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := readAdmissionDeploymentFile(path, 32<<10)
	if err != nil {
		return AdmissionReservation{}, err
	}
	var manifest AdmissionDeployment
	if err = decodeAdmissionDeployment(raw, &manifest); err != nil {
		return AdmissionReservation{}, err
	}
	if !admissionSiblingFile(manifest.ProofFile) || !admissionHash.MatchString(manifest.ProofSHA256) {
		return AdmissionReservation{}, errors.New("invalid Admission proof reference")
	}
	proofRaw, err := readAdmissionDeploymentFile(filepath.Join(filepath.Dir(path), manifest.ProofFile), 32<<10)
	if err != nil {
		return AdmissionReservation{}, err
	}
	if sha256Hex(proofRaw) != manifest.ProofSHA256 {
		return AdmissionReservation{}, errors.New("Admission proof digest mismatch")
	}
	var proof AdmissionDeploymentProof
	if err = decodeAdmissionDeployment(proofRaw, &proof); err != nil {
		return AdmissionReservation{}, err
	}
	if !admissionSiblingFile(proof.LogFile) {
		return AdmissionReservation{}, errors.New("invalid Admission log reference")
	}
	log, err := readAdmissionDeploymentFile(filepath.Join(filepath.Dir(path), proof.LogFile), 1<<20)
	if err != nil {
		return AdmissionReservation{}, err
	}
	engineDigest, err := hashAdmissionExecutable(ctx, executable)
	if err != nil {
		return AdmissionReservation{}, err
	}
	inventory, err := CollectProtectionInventory(ctx, probe, time.Now())
	if err != nil {
		return AdmissionReservation{}, err
	}
	if err = validateAdmissionDeploymentProof(manifest, proof, log, inventory, engineDigest); err != nil {
		return AdmissionReservation{}, err
	}
	if manifest.AlgorithmID == AdmissionStockCombinedAlgorithm {
		return ReserveStockAdmission(inventory, manifest.EarlyPriority, manifest.TrackedPriority, manifest.AllowedInterfaces, manifest.ExcludedInterfaces, manifest.ProofSHA256)
	}
	if manifest.TrackedPriority != 0 {
		return ReserveTrackedAdmission(inventory, manifest.EarlyPriority, manifest.TrackedPriority, manifest.AllowedInterfaces, manifest.ExcludedInterfaces, manifest.ProofSHA256)
	}
	return ReserveAdmission(inventory, manifest.EarlyPriority, manifest.AllowedInterfaces, manifest.ExcludedInterfaces, manifest.ProofSHA256)
}

func decodeAdmissionDeployment(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return errors.New("invalid Admission deployment JSON")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing Admission deployment data")
	}
	return nil
}

func admissionSiblingFile(name string) bool {
	return name != "" && len(name) <= 128 && name != "." && name != ".." && filepath.Base(name) == name && !strings.ContainsAny(name, "/\\:")
}

func validateAdmissionDeploymentProof(m AdmissionDeployment, p AdmissionDeploymentProof, log []byte, v ProtectionInventory, engineDigest string) error {
	legacy := m.SchemaVersion == 1 && m.AlgorithmID == AdmissionEarlyAlgorithm && m.TrackedPriority == 0
	tracked := m.SchemaVersion == 2 && m.AlgorithmID == AdmissionCombinedAlgorithm && m.TrackedPriority > -15 && m.TrackedPriority < -5
	stock := m.SchemaVersion == 3 && m.AlgorithmID == AdmissionStockCombinedAlgorithm && m.TrackedPriority > -15 && m.TrackedPriority < -5
	if (!legacy && !tracked && !stock) || p.SchemaVersion != m.SchemaVersion || p.TrackedPriority != m.TrackedPriority || p.AlgorithmID != m.AlgorithmID || m.EarlyPriority != p.EarlyPriority || p.Scope != "ISOLATED_NETNS_FUNCTIONAL" {
		return errors.New("unsupported Admission deployment proof")
	}
	if p.Kernel != v.Kernel || p.NftVersion != v.NftVersion || p.EngineSHA256 != engineDigest {
		return errors.New("Admission proof belongs to another platform or engine binary")
	}
	for _, digest := range []string{p.EngineSHA256, p.TestBinarySHA256, p.SourceDeltaSHA256, p.LogSHA256} {
		if !admissionHash.MatchString(digest) {
			return errors.New("incomplete Admission proof fingerprint")
		}
	}
	if sha256Hex(log) != p.LogSHA256 || bytes.Contains(log, []byte("--- FAIL:")) || !bytes.Contains(log, []byte("--- PASS: TestAdmissionKernelIsolated (")) || !bytes.Contains(log, []byte("--- PASS: TestAdmissionKernelNamespace (")) {
		return errors.New("Admission kernel proof log failed integrity or outcome checks")
	}
	for _, name := range admissionProofCases {
		if !bytes.Contains(log, []byte("--- PASS: TestAdmissionKernelNamespace/"+name+" (")) {
			return fmt.Errorf("Admission proof case missing: %s", name)
		}
	}
	if (tracked || stock) && (!bytes.Contains(log, []byte("--- PASS: TestTrackedAdmissionKernelIsolated (")) || !bytes.Contains(log, []byte(fmt.Sprintf("tracked_admission priority=%d\n", m.TrackedPriority)))) {
		return errors.New("tracked Admission requires compiled backend native proof in addition to early proof")
	}
	if stock {
		if !bytes.Contains(log, []byte("--- PASS: TestStockAdmissionKernelIsolated (")) || !bytes.Contains(log, []byte(fmt.Sprintf("stock_admission priority=%d\n", m.TrackedPriority))) {
			return errors.New("stock connlimit requires distinct compiled native proof")
		}
		for _, name := range stockAdmissionProofCases {
			if !bytes.Contains(log, []byte("stock_case="+name+" PASS\n")) {
				return fmt.Errorf("stock connlimit proof case missing: %s", name)
			}
		}
	}
	return nil
}

func readAdmissionDeploymentFile(path string, max int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > max {
		return nil, errors.New("Admission deployment file must be a bounded regular file")
	}
	if err = checkAdmissionFileOwner(before); err != nil {
		return nil, err
	}
	// Refuse replaceable parent directories and symlink components. Keep
	// deployment under a root-managed directory, not a temporary upload path.
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("Admission deployment directory is not canonical")
		}
		if err = checkAdmissionFileOwner(info); err != nil {
			return nil, err
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("Admission deployment file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errors.New("Admission deployment file exceeds read budget")
	}
	return data, nil
}

func hashAdmissionExecutable(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 256<<20 {
		return "", errors.New("invalid Admission engine artifact")
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		total += int64(n)
		if total > 256<<20 {
			return "", errors.New("Admission engine artifact exceeds hash budget")
		}
		h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
