package dataplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// AdmissionActivationBackend is an explicit assembly seam, not a capability
// inferred from snapshot fields. Implementations must preflight current kernel
// identity before any mutation and include Admission in the atomic bundle.
type AdmissionActivationBackend interface {
	AdmissionReservation() (AdmissionReservation, bool)
	PreflightAdmission(context.Context, *AdmissionPlan) error
}

func cloneAdmissionReservation(r AdmissionReservation) AdmissionReservation {
	r.AllowedInterfaces = append([]string(nil), r.AllowedInterfaces...)
	r.ExcludedInterfaces = append([]string(nil), r.ExcludedInterfaces...)
	return r
}

func sameAdmissionReservation(a, b AdmissionReservation) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// RegisterAdmission is called once by trusted engine assembly with a reviewed
// deployment reservation. Candidate/API cannot supply it. It verifies current
// platform and ownership without changing NIC settings or kernel rules.
func (n *NftRunner) RegisterAdmission(ctx context.Context, r AdmissionReservation) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.admissionReservation != nil {
		if sameAdmissionReservation(*n.admissionReservation, r) {
			return nil
		}
		return errors.New("admission reservation is immutable for this adapter lifetime")
	}
	if err := n.checkAdmissionPlatform(ctx, r); err != nil {
		return err
	}
	copy := cloneAdmissionReservation(r)
	n.admissionReservation = &copy
	return nil
}

func (n *NftRunner) AdmissionReservation() (AdmissionReservation, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.admissionReservation == nil {
		return AdmissionReservation{}, false
	}
	return cloneAdmissionReservation(*n.admissionReservation), true
}

func (n *NftRunner) checkAdmissionPlatform(ctx context.Context, r AdmissionReservation) error {
	v, err := CollectProtectionInventory(ctx, ExecProtectionInventoryProbe{NftBinary: n.Binary}, time.Now())
	if err != nil {
		return err
	}
	current, err := ReserveAdmission(v, r.EarlyPriority, r.AllowedInterfaces, r.ExcludedInterfaces, r.ProofDigest)
	if r.TrackedPriority != 0 {
		current, err = ReserveTrackedAdmission(v, r.EarlyPriority, r.TrackedPriority, r.AllowedInterfaces, r.ExcludedInterfaces, r.ProofDigest)
	}
	if r.ID == AdmissionStockCombinedAlgorithm {
		current, err = ReserveStockAdmission(v, r.EarlyPriority, r.TrackedPriority, r.AllowedInterfaces, r.ExcludedInterfaces, r.ProofDigest)
	}
	if err != nil {
		return err
	}
	if !sameAdmissionReservation(current, r) {
		return errors.New("admission platform, offloads or reservation changed")
	}
	return nil
}

func (n *NftRunner) PreflightAdmission(ctx context.Context, p *AdmissionPlan) error {
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, err := n.admissionTransactionLocked(ctx, p)
	return err
}

// ReadAdmissionSample is a read-only, bounded telemetry operation. The caller
// supplies a deadline; it does not wait indefinitely for a privileged mutation.
func (n *NftRunner) ReadAdmissionSample(ctx context.Context, p AdmissionPlan) ([]domain.AdmissionStatistics, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := n.lockAdmissionRead(ctx); err != nil {
		return nil, err
	}
	defer n.mu.RUnlock()
	if n.admissionReservation == nil || !sameAdmissionReservation(p.Reservation, *n.admissionReservation) {
		return nil, domain.ErrProtectionUnsupported
	}
	if err := n.checkAdmissionPlatform(ctx, p.Reservation); err != nil {
		return nil, err
	}
	raw, identity, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return nil, err
	}
	if identity != p.Digest {
		return nil, errors.New("admission telemetry plan mismatch")
	}
	state, err := admissionStaticDigest(raw)
	if err != nil {
		return nil, err
	}
	if state != n.admissionStaticState || state == "" {
		return nil, errors.New("admission telemetry static state drift")
	}
	reader, err := NewAdmissionKernelReader(admissionRawTable(raw), p)
	if err != nil {
		return nil, err
	}
	return reader.ReadAll(ctx)
}

// OFF must mean the owned limiter is absent, not merely that Running says OFF.
// This observer reports drift; only the activation coordinator may repair it.
func (n *NftRunner) CheckAdmissionDisabled(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := n.lockAdmissionRead(ctx); err != nil {
		return err
	}
	defer n.mu.RUnlock()
	if n.admissionReservation == nil {
		return domain.ErrProtectionUnsupported
	}
	exists, err := n.tableExists(ctx, AdmissionTableName)
	if err != nil {
		return err
	}
	if exists {
		return errors.New("Admission is configured OFF but a limiter table exists")
	}
	return nil
}

func (n *NftRunner) lockAdmissionRead(ctx context.Context) error {
	for !n.mu.TryRLock() {
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		n.mu.RUnlock()
		return err
	}
	return nil
}

func (n *NftRunner) admissionTransactionLocked(ctx context.Context, p *AdmissionPlan) (string, error) {
	if n.admissionReservation == nil {
		if p != nil {
			return "", domain.ErrProtectionUnsupported
		}
		return "", nil // exact legacy adapter path: no new probing or objects
	}
	var script string
	if p != nil {
		if !sameAdmissionReservation(p.Reservation, *n.admissionReservation) {
			return "", errors.New("snapshot uses a different admission reservation")
		}
		if err := n.checkAdmissionPlatform(ctx, p.Reservation); err != nil {
			return "", err
		}
		var err error
		script, err = RenderAdmissionTable(*p)
		if err != nil {
			return "", err
		}
	}
	exists, err := n.tableExists(ctx, AdmissionTableName)
	if err != nil {
		return "", err
	}
	if !exists {
		return script, nil
	}
	raw, identity, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return "", err
	}
	if p != nil && identity == p.Digest {
		state, err := admissionStaticDigest(raw)
		if err != nil {
			return "", err
		}
		if state == n.admissionStaticState || n.admissionStaticState == "" && n.matchingAdmissionContinuity(p, state) {
			return "", nil
		} // preserve bucket/counters on exact reapply
	}
	return "delete table inet " + AdmissionTableName + "\n" + script, nil
}

func (n *NftRunner) readOwnedAdmissionLocked(ctx context.Context) ([]byte, string, error) {
	raw, err := (ExecAdmissionTableReader{NftBinary: n.Binary}).ReadAdmissionTable(ctx)
	if err != nil {
		return nil, "", err
	}
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, "", err
	}
	tables := 0
	identity := ""
	for _, item := range doc.Objects {
		for _, kind := range []string{"table", "chain"} {
			body, ok := item[kind]
			if !ok {
				continue
			}
			var o struct{ Family, Table, Name, Comment string }
			if err := json.Unmarshal(body, &o); err != nil {
				return nil, "", err
			}
			if o.Family != "inet" {
				return nil, "", errors.New("foreign admission family")
			}
			if kind == "table" {
				if o.Name != AdmissionTableName || o.Comment != AdmissionOwnerComment {
					return nil, "", errors.New("foreign admission table owner")
				}
				tables++
			} else if o.Name == "identity" {
				if o.Table != AdmissionTableName || identity != "" || !admissionHash.MatchString(o.Comment) {
					return nil, "", errors.New("invalid admission table identity")
				}
				identity = o.Comment
			}
		}
	}
	if tables != 1 || identity == "" {
		return nil, "", errors.New("unowned or incomplete admission table")
	}
	return raw, identity, nil
}

type admissionRawTable []byte

func (r admissionRawTable) ReadAdmissionTable(context.Context) ([]byte, error) { return r, nil }

func (n *NftRunner) recordAdmissionReadbackLocked(ctx context.Context, p *AdmissionPlan) error {
	if n.admissionReservation == nil {
		return nil
	}
	if p == nil {
		n.admissionStaticState = ""
		return n.persistAdmissionContinuity(nil)
	}
	raw, identity, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return err
	}
	if identity != p.Digest {
		return errors.New("admission readback plan mismatch")
	}
	reader, err := NewAdmissionKernelReader(admissionRawTable(raw), *p)
	if err != nil {
		return err
	}
	if _, err = reader.ReadAll(ctx); err != nil {
		return err
	}
	n.admissionStaticState, err = admissionStaticDigest(raw)
	if err != nil {
		return err
	}
	return n.persistAdmissionContinuity(p)
}

func (n *NftRunner) verifyAdmissionLocked(ctx context.Context, p *AdmissionPlan) error {
	if n.admissionReservation == nil {
		if p != nil {
			return domain.ErrProtectionUnsupported
		}
		return nil
	}
	if p == nil {
		exists, err := n.tableExists(ctx, AdmissionTableName)
		if err != nil {
			return err
		}
		if exists {
			return errors.New("disabled admission table still exists")
		}
		return nil
	}
	raw, identity, err := n.readOwnedAdmissionLocked(ctx)
	if err != nil {
		return err
	}
	if identity != p.Digest {
		return errors.New("admission verification plan mismatch")
	}
	state, err := admissionStaticDigest(raw)
	if err != nil {
		return err
	}
	if n.admissionStaticState == "" || state != n.admissionStaticState {
		return errors.New("admission static rule or table incarnation drift")
	}
	return nil
}

// Preserve order and object handles; remove only mutable counter values and
// command metadata. A table recreated outside activation is a different state.
func admissionStaticDigest(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		return "", err
	}
	objects, ok := doc["nftables"].([]any)
	if !ok {
		return "", errors.New("invalid admission state")
	}
	var scrub func(any)
	scrub = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for key, child := range v {
				if key == "counter" {
					if c, ok := child.(map[string]any); ok {
						delete(c, "packets")
						delete(c, "bytes")
					}
				}
				scrub(child)
			}
		case []any:
			for _, child := range v {
				scrub(child)
			}
		}
	}
	filtered := make([]any, 0, len(objects))
	for _, item := range objects {
		if m, ok := item.(map[string]any); ok {
			if _, meta := m["metainfo"]; meta {
				continue
			}
		}
		scrub(item)
		filtered = append(filtered, item)
	}
	data, err := json.Marshal(filtered)
	if err != nil {
		return "", fmt.Errorf("admission static state: %w", err)
	}
	return sha256Hex(data), nil
}
