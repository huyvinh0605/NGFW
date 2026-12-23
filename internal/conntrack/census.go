package conntrack

import (
	"context"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// CensusSource deliberately grants no mutation or subscription authority.
type CensusSource interface {
	Dump(context.Context, DumpLimits, func(Record) error) (DumpResult, error)
}

// A dump spans an interval; Complete is not a packet-atomic admission barrier.
// Its count includes connections existing before engine startup/activation.
// Never derive new connections/second by subtracting two census counts.
type ConnectionCensus struct {
	BootID         string    `json:"boot_id"`
	NetworkNS      string    `json:"network_namespace"`
	Scope          string    `json:"scope"`
	Consistency    string    `json:"consistency"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
	Complete       bool      `json:"complete"`
	Connections    *uint64   `json:"connections,string,omitempty"`
	Duplicates     uint64    `json:"duplicate_records,string"`
	StrongIdentity bool      `json:"strong_identity"`
	Failure        string    `json:"failure,omitempty"`
}

// ReadConnectionCensus reuses M2's bounded LinuxSource. No sessions, counters,
// timeouts, marks or conntrack entries are changed, and no second event consumer
// is created. A partial/ambiguous dump never becomes a successful zero count.
func ReadConnectionCensus(ctx context.Context, source CensusSource, boot, namespace string, limits DumpLimits) (ConnectionCensus, error) {
	out := ConnectionCensus{BootID: boot, NetworkNS: namespace, Scope: "ALL_CONNTRACK_ENTRIES_IN_NETNS", Consistency: "NON_ATOMIC_DUMP", StartedAt: time.Now().UTC(), StrongIdentity: true}
	finish := func(err error) (ConnectionCensus, error) {
		out.FinishedAt = time.Now().UTC()
		if err != nil {
			out.Connections, out.Complete, out.StrongIdentity = nil, false, false
		}
		return out, err
	}
	if source == nil || boot == "" || boot == "unknown-boot" || namespace == "" || limits.MaxRecords <= 0 || limits.MaxRecords > 32768 || limits.MaxBytes <= 0 || limits.MaxBytes > 32<<20 || limits.Deadline <= 0 || limits.Deadline > 10*time.Second {
		out.Failure = "INVALID_CENSUS_BUDGET_OR_IDENTITY"
		return finish(errors.New(out.Failure))
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Deadline)
	defer cancel()
	// Both maps are bounded by MaxRecords. Keys include namespace, CT zone,
	// family and original tuple. SNAT-visible addresses never become identity.
	tuples := make(map[domain.ConntrackIdentity]domain.ConntrackIdentity)
	ids := make(map[domain.ConntrackIdentity]domain.ConntrackIdentity)
	visited := 0
	var visitErr error
	result, err := source.Dump(ctx, limits, func(record Record) error {
		if visitErr != nil {
			return visitErr
		}
		visit := func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			visited++
			if visited > limits.MaxRecords {
				return ErrDumpIncomplete
			}
			id := record.Identity
			if !record.Presence.ID || !record.Presence.OriginalTuple || id.ID == 0 || id.BootID != boot || id.NetworkNS != namespace || (id.Family != domain.FamilyIPv4 && id.Family != domain.FamilyIPv6) || !id.Original.Valid() || id.Family != id.Original.Family || record.OriginalTuple != id.Original {
				return ErrAmbiguousIdentity
			}
			tuple, kernel := id, id
			tuple.ID, tuple.KernelStart = 0, 0
			kernel.Original, kernel.KernelStart = domain.Tuple{}, 0
			oldTuple, hasTuple := tuples[tuple]
			oldKernel, hasKernel := ids[kernel]
			if hasTuple || hasKernel {
				if !hasTuple || !hasKernel || oldTuple != id || oldKernel != id {
					return ErrAmbiguousIdentity
				}
				out.Duplicates++
				return nil
			}
			if id.KernelStart == 0 || !record.Presence.Timestamp {
				out.StrongIdentity = false
			}
			tuples[tuple], ids[kernel] = id, id
			return nil
		}
		visitErr = visit()
		return visitErr
	})
	if err == nil {
		err = visitErr
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && (!result.Complete || result.Failure != "" || result.Records != visited || result.Bytes < 0 || result.Bytes > limits.MaxBytes) {
		err = ErrDumpIncomplete
	}
	if err != nil {
		out.Failure = "INCOMPLETE_OR_AMBIGUOUS_DUMP"
		return finish(err)
	}
	count := uint64(len(tuples))
	out.Connections, out.Complete = &count, true
	return finish(nil)
}
