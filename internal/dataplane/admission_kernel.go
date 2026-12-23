package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type AdmissionTableReader interface {
	ReadAdmissionTable(context.Context) ([]byte, error)
}

type ExecAdmissionTableReader struct{ NftBinary string }

func (r ExecAdmissionTableReader) ReadAdmissionTable(ctx context.Context) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, domain.ErrProtectionUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	binary := r.NftBinary
	if binary == "" {
		binary = "nft"
	}
	cmd := exec.CommandContext(ctx, binary, "--json", "list", "table", "inet", AdmissionTableName)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	out, diagnostic := &inventoryBuffer{max: 2 << 20}, &inventoryBuffer{max: 8 << 10}
	cmd.Stdout, cmd.Stderr = out, diagnostic
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("read owned admission table: %w", err)
	}
	return out.Bytes(), nil
}

type AdmissionKernelReader struct {
	reader AdmissionTableReader
	plan   AdmissionPlan
}

func NewAdmissionKernelReader(reader AdmissionTableReader, plan AdmissionPlan) (*AdmissionKernelReader, error) {
	if reader == nil {
		return nil, errors.New("admission table reader required")
	}
	if _, err := RenderAdmissionTable(plan); err != nil {
		return nil, err
	}
	return &AdmissionKernelReader{reader: reader, plan: plan.Clone()}, nil
}

func (r *AdmissionKernelReader) ReadAdmissionCounters(ctx context.Context, ruleID, epoch string) (domain.AdmissionStatistics, error) {
	registered := false
	for _, pr := range r.plan.Rules {
		if pr.Rule.ID == ruleID {
			registered = true
			break
		}
	}
	if !registered {
		return domain.AdmissionStatistics{}, errors.New("unregistered admission rule")
	}
	all, err := r.ReadAll(ctx)
	if err != nil {
		return domain.AdmissionStatistics{}, err
	}
	for _, s := range all {
		if s.RuleID == ruleID {
			if s.Epoch != epoch {
				return domain.AdmissionStatistics{}, errors.New("admission counter incarnation changed")
			}
			return s, nil
		}
	}
	return domain.AdmissionStatistics{}, errors.New("registered admission counter unavailable")
}

// ReadAll performs one bounded dump per sample, regardless of rule count.
// nft dumps are not a packet-atomic snapshot. Observed is the sum of the two
// classified outcome counters; these per-rule figures must not be summed into
// a unique system-wide packet total when scopes overlap.
func (r *AdmissionKernelReader) ReadAll(ctx context.Context) ([]domain.AdmissionStatistics, error) {
	raw, err := r.reader.ReadAdmissionTable(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 2<<20 {
		return nil, errors.New("invalid admission counter response size")
	}
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("invalid admission counter response")
	}
	if len(doc.Objects) > 10000 {
		return nil, domain.ErrProtectionCapacity
	}
	tableFound, identityFound := false, false
	var tableHandle uint64
	type counter struct {
		Packets *uint64 `json:"packets"`
		Bytes   *uint64 `json:"bytes"`
	}
	counters := map[string]counter{}
	for _, item := range doc.Objects {
		for _, kind := range []string{"table", "chain", "counter"} {
			body, ok := item[kind]
			if !ok {
				continue
			}
			var obj struct {
				Family  string  `json:"family"`
				Table   string  `json:"table"`
				Name    string  `json:"name"`
				Comment string  `json:"comment"`
				Packets *uint64 `json:"packets"`
				Bytes   *uint64 `json:"bytes"`
				Handle  *uint64 `json:"handle"`
			}
			if err := json.Unmarshal(body, &obj); err != nil {
				return nil, errors.New("invalid admission counter value")
			}
			if obj.Family != "inet" || kind != "table" && obj.Table != AdmissionTableName {
				return nil, errors.New("foreign admission counter object")
			}
			switch kind {
			case "table":
				if tableFound || obj.Name != AdmissionTableName || obj.Comment != AdmissionOwnerComment || obj.Handle == nil || *obj.Handle == 0 {
					return nil, errors.New("admission table ownership mismatch")
				}
				tableFound = true
				tableHandle = *obj.Handle
			case "chain":
				if obj.Name == "identity" {
					if identityFound || obj.Comment != r.plan.Digest {
						return nil, errors.New("admission counter epoch mismatch")
					}
					identityFound = true
				}
			case "counter":
				if _, exists := counters[obj.Name]; exists || obj.Packets == nil || obj.Bytes == nil {
					return nil, errors.New("missing or duplicate admission counter")
				}
				counters[obj.Name] = counter{obj.Packets, obj.Bytes}
			}
		}
	}
	if !tableFound || !identityFound {
		return nil, errors.New("admission ownership or epoch unavailable")
	}
	expectedCounters := 2 * len(r.plan.Rules)
	for _, pr := range r.plan.Rules {
		if pr.Rule.AlgorithmID == AdmissionStockAlgorithm {
			expectedCounters += 2
		}
	}
	if len(counters) != expectedCounters {
		return nil, errors.New("admission counter object count mismatch")
	}
	result := make([]domain.AdmissionStatistics, 0, len(r.plan.Rules))
	for _, pr := range r.plan.Rules {
		name := admissionRuleName(pr.Rule.ID)
		under, ok1 := counters[name+"_under"]
		over, ok2 := counters[name+"_over"]
		if !ok1 || !ok2 {
			return nil, errors.New("registered admission counter missing")
		}
		u, o, unit := *under.Packets, *over.Packets, "PACKETS"
		if pr.Rule.Metric == "BYTES_PER_SECOND" {
			u, o, unit = *under.Bytes, *over.Bytes, "L3_BYTES"
		}
		if u == math.MaxUint64 || o == math.MaxUint64 || u > math.MaxUint64-o {
			return nil, errors.New("admission counter saturated")
		}
		observed, admitted, rejected := u+o, u, o
		if r.plan.Mode == "OBSERVE" {
			admitted, rejected = observed, 0
		}
		sample := domain.AdmissionStatistics{RuleID: pr.Rule.ID, Epoch: admissionCounterEpoch(r.plan.Digest, tableHandle),
			ScopeID: pr.Rule.Scope.ID, Target: pr.Rule.Target, Direction: pr.Rule.Scope.Direction, AlgorithmID: pr.Rule.AlgorithmID,
			Unit: unit, Mode: r.plan.Mode, Observed: &observed, Admitted: &admitted, Rejected: &rejected, WouldReject: &o}
		if pr.Rule.AlgorithmID == AdmissionStockAlgorithm {
			seen, ok3 := counters[name+"_seen"]
			bypass, ok4 := counters[name+"_bypass"]
			if !ok3 || !ok4 || *seen.Packets == math.MaxUint64 || *bypass.Packets == math.MaxUint64 {
				return nil, errors.New("stock connlimit evaluation counters missing or saturated")
			}
			// Dumps are not packet-atomic. In particular, internal NF_DROP can
			// bypass both outcome counters. Never synthesize observed or errors.
			observed, admitted = *seen.Packets, u
			sample.Unit = "PACKET_EVALUATIONS"
			confirmed := *bypass.Packets
			sample.ConfirmedBypass = &confirmed
			sample.Connection = domain.StockConnectionAccounting(r.plan.Mode)
			if r.plan.Mode == "OBSERVE" {
				sample.WouldReject = nil // no native meter was evaluated
			}
		}
		result = append(result, sample)
	}
	return result, nil
}

// A replacement/rollback can recreate the same static plan with fresh counters.
// nft's table handle fences that incarnation; the plan digest already binds
// boot ID and network namespace through the platform reservation.
func admissionCounterEpoch(digest string, handle uint64) string {
	return digest + ":" + strconv.FormatUint(handle, 10)
}
