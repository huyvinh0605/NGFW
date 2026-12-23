package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
)

const connectionInputCapacity = 4096

// ConnectionInputCursor is private to the engine/backend boundary, not the UI
// event stream. A cursor from another engine must never acknowledge records.
type ConnectionInputCursor struct {
	StreamID string
	Sequence uint64
}

// ConnectionObservation carries M2's original identity and NAT evidence. It
// does not manufacture a session, an ingress interface or an admission verdict.
// DUMP_RECORD is an upsert candidate; absence from a dump is NOT a DESTROY.
type ConnectionObservation struct {
	Sequence   uint64
	Kind       string
	EventKind  conntrack.EventKind
	Record     conntrack.Record
	At         time.Time
	ResyncID   uint64
	Generation uint64
	Topology   uint64
	Loss       uint64
	Complete   bool
}

type ConnectionInputBatch struct {
	Items  []ConnectionObservation
	Next   ConnectionInputCursor
	Latest uint64
	Gap    bool
	Status domain.AdmissionConnectionInput
}

// A bounded transport, not a second connection database. M2 alone owns the
// source, event consumer, conflict ledger and resync. All fields below are
// protected by Runtime.applyMu; ingestion only checks the atomic pointer.
type connectionInputLog struct {
	items                      []ConnectionObservation
	next                       uint64
	streamID                   string
	active, completed          uint64
	generation, topology, loss uint64
	completeAt                 time.Time
	failed                     bool
}

// Trusted assembly only. Late installation requests a fresh shared M2 resync;
// it cannot adopt a dump whose BEGIN predates this reader. No extra netlink
// subscription, conntrack dump loop or session store is created.
func (r *Runtime) enableConnectionInput(capacity int) {
	r.applyMu.Lock()
	r.ingestMu.Lock()
	installed := false
	if r.connectionInput.Load() == nil {
		if capacity <= 0 || capacity > 32768 {
			capacity = connectionInputCapacity
		}
		r.connectionInput.Store(&connectionInputLog{
			items:    make([]ConnectionObservation, capacity),
			streamID: "connections-" + r.Events.StreamID(),
		})
		installed = true
	}
	r.ingestMu.Unlock()
	r.applyMu.Unlock()
	r.mu.RLock()
	started := r.started
	r.mu.RUnlock()
	if installed && started {
		r.wakeResync()
	}
}

func cloneConnectionRecord(record conntrack.Record) conntrack.Record {
	if record.ReplyTuple != nil {
		reply := *record.ReplyTuple
		record.ReplyTuple = &reply
	}
	// Raw diagnostic strings are not part of the accounting contract. Do not
	// retain arbitrarily large source text in the bounded observation ring.
	record.RawState = ""
	if len(record.TCPState) > 32 {
		record.TCPState = ""
	}
	return record
}

// Caller holds applyMu. There is no I/O or callback into an Admission worker.
func (r *Runtime) publishConnectionInput(item ConnectionObservation) {
	log := r.connectionInput.Load()
	if log == nil {
		return
	}
	item.Generation, item.Topology = r.resyncVersion()
	item.Loss = r.lossVersion.Load()
	item.At = time.Now().UTC()
	item.Record = cloneConnectionRecord(item.Record)
	log.next++
	item.Sequence = log.next
	log.items[(log.next-1)%uint64(len(log.items))] = item
}

func (r *Runtime) beginConnectionResync(id uint64) {
	if log := r.connectionInput.Load(); log != nil {
		log.active = id
		log.generation, log.topology = r.resyncVersion()
		log.loss = r.lossVersion.Load()
		r.publishConnectionInput(ConnectionObservation{Kind: "DUMP_BEGIN", ResyncID: id})
	}
}

func (r *Runtime) connectionDumpRecord(id uint64, record conntrack.Record) {
	if log := r.connectionInput.Load(); log != nil && log.active == id {
		r.publishConnectionInput(ConnectionObservation{Kind: "DUMP_RECORD", ResyncID: id, Record: record})
	}
}

func (r *Runtime) endConnectionResync(id uint64, complete bool) {
	if log := r.connectionInput.Load(); log != nil && log.active == id {
		generation, topology := r.resyncVersion()
		r.mu.RLock()
		fatal := r.eventSourceFailed
		r.mu.RUnlock()
		complete = complete && !fatal && log.loss == r.lossVersion.Load() && log.generation == generation && log.topology == topology
		r.publishConnectionInput(ConnectionObservation{Kind: "DUMP_END", ResyncID: id, Complete: complete})
		log.active, log.failed = 0, !complete
		if complete {
			log.completed, log.completeAt = id, time.Now().UTC()
		}
	}
}

func (r *Runtime) abortOpenConnectionResync(id uint64) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.endConnectionResync(id, false)
}

// ReadConnectionInput copies a bounded batch without stealing M2 events.
// OBSERVING means a completed M2 observation pass in the current domain, NOT
// an atomic kernel baseline or proof that a connection limiter is installed.
// A consumer must discard its candidate on Gap, failed END or domain change,
// and only use BEGIN/records/events/END belonging to an intact resync interval.
func (r *Runtime) ReadConnectionInput(ctx context.Context, cursor ConnectionInputCursor, limit int) (ConnectionInputBatch, error) {
	return r.readConnectionInput(ctx, cursor, limit, false)
}

func (r *Runtime) connectionInputStatus(ctx context.Context) (domain.AdmissionConnectionInput, error) {
	batch, err := r.readConnectionInput(ctx, ConnectionInputCursor{}, 0, true)
	return batch.Status, err
}

func (r *Runtime) readConnectionInput(ctx context.Context, cursor ConnectionInputCursor, limit int, statusOnly bool) (ConnectionInputBatch, error) {
	if err := ctx.Err(); err != nil {
		return ConnectionInputBatch{}, err
	}
	if !r.applyMu.TryLock() {
		return ConnectionInputBatch{}, domain.ErrProtectionUnavailable
	}
	defer r.applyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ConnectionInputBatch{}, err
	}
	log := r.connectionInput.Load()
	if log == nil {
		return ConnectionInputBatch{}, domain.ErrProtectionUnsupported
	}
	if limit <= 0 || limit > 1024 {
		limit = 1024
	}
	r.mu.RLock()
	started, fatal, running := r.started, r.eventSourceFailed, r.runCtx
	generation, topology := r.generation, r.hostAddressGeneration
	r.mu.RUnlock()
	loss := r.lossVersion.Load()
	status := domain.AdmissionConnectionInput{
		Source: "M2_CONNTRACK", State: "OBSERVING", Consistency: "ASYNCHRONOUS_NON_ATOMIC",
		Generation: generation, Topology: topology, LossVersion: loss,
		LastCompleteResync: log.completed, LastCompleteAt: log.completeAt,
	}
	switch {
	case !started || running == nil || running.Err() != nil:
		status.State, status.Reason = "STOPPED", "M2 conntrack runtime is not running"
	case fatal:
		status.State, status.Reason = "DEGRADED", "M2 conntrack event source failed"
	case log.active != 0:
		status.State, status.Reason = "RESYNCING", "shared M2 reconciliation is in progress"
	case log.failed || log.completed != 0 && (log.loss != loss || log.generation != generation || log.topology != topology):
		status.State, status.Reason = "DEGRADED", "M2 observation loss or configuration/topology change requires reconciliation"
	case log.completed == 0:
		status.State, status.Reason = "WAITING", "waiting for a complete shared M2 reconciliation"
	}
	batch := ConnectionInputBatch{Latest: log.next, Status: status, Next: ConnectionInputCursor{StreamID: log.streamID, Sequence: cursor.Sequence}}
	if statusOnly {
		return batch, nil
	}
	oldest := uint64(1)
	if log.next > uint64(len(log.items)) {
		oldest = log.next - uint64(len(log.items)) + 1
	}
	if cursor.StreamID != "" && cursor.StreamID != log.streamID || cursor.StreamID == "" && cursor.Sequence != 0 || cursor.Sequence > log.next || cursor.Sequence < oldest-1 {
		batch.Gap = true
		batch.Next.Sequence = oldest - 1
	}
	for sequence := batch.Next.Sequence + 1; sequence <= log.next && len(batch.Items) < limit; sequence++ {
		item := log.items[(sequence-1)%uint64(len(log.items))]
		item.Record = cloneConnectionRecord(item.Record)
		batch.Items = append(batch.Items, item)
		batch.Next.Sequence = sequence
	}
	if batch.Gap {
		batch.Status.State = "DEGRADED"
		batch.Status.Reason = fmt.Sprintf("connection observation cursor gap; retained records begin at %d", oldest)
	}
	return batch, nil
}

// Wake the existing M2 reconciliation worker. Calls coalesce; no second worker
// or independent conntrack subscription is needed by Admission.
func (r *Runtime) requestConnectionResync() { r.wakeResync() }
