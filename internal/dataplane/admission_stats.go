package dataplane

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// AdmissionCounterReader must read only a registered rule's counters. This
// interface conveys no authority to allocate hooks or install nft rules.
type AdmissionCounterReader interface {
	ReadAdmissionCounters(context.Context, string, string) (domain.AdmissionStatistics, error)
}

type AdmissionStats struct {
	reader        AdmissionCounterReader
	ruleID, epoch string
	timeout       time.Duration
	gate          chan struct{}
	last          domain.AdmissionStatistics
}

func NewAdmissionStats(reader AdmissionCounterReader, ruleID, epoch string, timeout time.Duration) (*AdmissionStats, error) {
	if reader == nil || ruleID == "" || epoch == "" || len(ruleID) > 128 || len(epoch) > 128 || timeout <= 0 || timeout > 5*time.Second {
		return nil, errors.New("invalid admission counter reader registration")
	}
	return &AdmissionStats{reader: reader, ruleID: ruleID, epoch: epoch, timeout: timeout, gate: make(chan struct{}, 1), last: domain.AdmissionStatistics{RuleID: ruleID, Epoch: epoch, Stale: true, Reason: "NOT_SAMPLED"}}, nil
}

// Poll keeps unknown distinct from zero, and preserves the last observation
// after failure. It never resets kernel counters or adds overlapping scopes.
func (s *AdmissionStats) Poll(ctx context.Context, now time.Time) (domain.AdmissionStatistics, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return domain.AdmissionStatistics{RuleID: s.ruleID, Epoch: s.epoch, Stale: true, Reason: "READ_TIMEOUT"}, ctx.Err()
	}
	if now.IsZero() {
		return s.last.Clone(), errors.New("counter sample time is required")
	}
	if !s.last.SampledAt.IsZero() && !now.After(s.last.SampledAt) {
		return s.last.Clone(), errors.New("counter sample time must advance")
	}
	next, err := s.reader.ReadAdmissionCounters(ctx, s.ruleID, s.epoch)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil && (next.RuleID != s.ruleID || next.Epoch != s.epoch || next.Stale || s.last.Unit != "" && next.Unit != s.last.Unit || s.last.Mode != "" && next.Mode != s.last.Mode || !s.last.SampledAt.IsZero() && !s.last.SameScope(next)) {
		err = errors.New("counter identity or readiness mismatch")
	}
	if err == nil && next.AlgorithmID != AdmissionStockAlgorithm {
		// Counts describe a single scope. Overflow cannot be hidden by addition.
		if next.Observed != nil && next.Admitted != nil && *next.Admitted > *next.Observed {
			err = errors.New("counter accounting inconsistent")
		}
		if next.Observed != nil && next.Rejected != nil && *next.Rejected > *next.Observed {
			err = errors.New("counter accounting inconsistent")
		}
		if next.Observed != nil && next.Admitted != nil && next.Rejected != nil && *next.Admitted > *next.Observed-*next.Rejected {
			err = errors.New("counter accounting inconsistent")
		}
	}
	if err != nil {
		s.last.Stale = true
		s.last.Reason = "COUNTER_READ_FAILED"
		return s.last.Clone(), err
	}
	next = next.Clone()
	next.SampledAt = now.UTC()
	next.Stale = false
	if counterRewound(s.last.Observed, next.Observed) || counterRewound(s.last.Admitted, next.Admitted) || counterRewound(s.last.Rejected, next.Rejected) || counterRewound(s.last.WouldReject, next.WouldReject) || counterRewound(s.last.ConfirmedBypass, next.ConfirmedBypass) {
		s.last.Stale = true
		s.last.Reason = "COUNTER_RESET_WITHOUT_EPOCH"
		return s.last.Clone(), errors.New("counter reset requires a new registered epoch")
	}
	s.last = next
	return s.last.Clone(), nil
}

func counterRewound(old, next *uint64) bool { return old != nil && next != nil && *next < *old }

// AdmissionCounterDelta returns unknown for a stale/reset/missing observation.
// Callers must keep rule scopes separate; these deltas are not unique totals.
func AdmissionCounterDelta(old, next domain.AdmissionStatistics) domain.AdmissionStatistics {
	out := domain.AdmissionStatistics{RuleID: next.RuleID, Epoch: next.Epoch, ScopeID: next.ScopeID, Target: next.Target, Direction: next.Direction, AlgorithmID: next.AlgorithmID, Unit: next.Unit, Mode: next.Mode, SampledAt: next.SampledAt, Stale: true, Reason: "DELTA_UNAVAILABLE"}
	out.Connection = next.Clone().Connection
	if old.Stale || next.Stale || old.RuleID != next.RuleID || old.Epoch != next.Epoch || old.Unit != next.Unit || old.Mode != next.Mode || !old.SameScope(next) || old.SampledAt.IsZero() || !next.SampledAt.After(old.SampledAt) {
		return out
	}
	delta := func(a, b *uint64) *uint64 {
		if a == nil || b == nil || *b < *a {
			return nil
		}
		n := *b - *a
		return &n
	}
	out.Observed = delta(old.Observed, next.Observed)
	out.Admitted = delta(old.Admitted, next.Admitted)
	out.Rejected = delta(old.Rejected, next.Rejected)
	out.WouldReject = delta(old.WouldReject, next.WouldReject)
	out.ConfirmedBypass = delta(old.ConfirmedBypass, next.ConfirmedBypass)
	out.Stale = out.Observed == nil || out.Admitted == nil || out.Rejected == nil
	if next.AlgorithmID == AdmissionStockAlgorithm && out.ConfirmedBypass == nil {
		out.Stale = true
	}
	if !out.Stale {
		out.Reason = ""
	}
	return out
}
