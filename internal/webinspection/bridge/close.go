package bridge

import (
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

type ConnectionClose struct {
	Runtime      RuntimeBinding `json:"runtime"`
	ConnectionID string         `json:"connection_id"`
}
type CloseReceipt struct {
	Runtime      RuntimeBinding `json:"runtime"`
	ConnectionID string         `json:"connection_id"`
	Accepted     bool           `json:"accepted"`
	Duplicate    bool           `json:"duplicate"`
}

func DecodeConnectionClose(raw []byte) (ConnectionClose, error) {
	var v ConnectionClose
	if gateipc.DecodeWebObject(raw, &v, "runtime", "connection_id") != nil || v.Runtime.Validate() != nil || !domain.ValidGateInstanceID(v.ConnectionID) {
		return ConnectionClose{}, ErrProtocol
	}
	return v, nil
}

// ClosePeerConnection handles close-before-open ordering across different Unix
// exchanges. The five-second metadata tombstone exceeds the two-second bridge
// exchange deadline; it is not a buffer-lease TTL or a conntrack timeout.
func (b *Broker) ClosePeerConnection(in ConnectionClose) (CloseReceipt, error) {
	if in.Runtime != b.runtime || !domain.ValidGateInstanceID(in.ConnectionID) {
		return CloseReceipt{}, ErrProtocol
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for id, expiry := range b.closed {
		if !now.Before(expiry) {
			delete(b.closed, id)
		}
	}
	_, duplicate := b.closed[in.ConnectionID]
	b.closeConnectionLocked(in.ConnectionID)
	if !duplicate && len(b.closed) >= b.maxConnections {
		// Cannot safely remember a close before an in-flight open: refuse new
		// work until supervisor replacement, rather than resurrect that context.
		b.quiescing = true
		for _, r := range b.requests {
			r.cancel()
		}
		return CloseReceipt{}, ErrProtocol
	}
	b.closed[in.ConnectionID] = now.Add(5 * time.Second)
	return CloseReceipt{in.Runtime, in.ConnectionID, true, duplicate}, nil
}
