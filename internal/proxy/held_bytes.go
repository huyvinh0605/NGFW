package proxy

import (
	"net/netip"
	"sync"
)

// heldByteLease belongs to one handler, including its raw replay. All byte
// changes use the gate mutex so global and per-client admission is atomic.
type heldByteLease struct {
	gate   *HTTP1RequestGate
	client netip.Addr
	bytes  int
	once   sync.Once
}

func (gate *HTTP1RequestGate) byteLease(client netip.Addr) *heldByteLease {
	return &heldByteLease{gate: gate, client: client.Unmap()}
}

func (lease *heldByteLease) reserve(bytes int) bool {
	if bytes <= 0 {
		return true
	}
	gate := lease.gate
	limits := gate.Limits.WithDefaults()
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if bytes > limits.MaxHeldHTTPBytes-gate.heldBytes || bytes > limits.MaxHeldHTTPBytesPerClient-gate.clientHeldBytes[lease.client] {
		return false
	}
	if gate.clientHeldBytes == nil {
		gate.clientHeldBytes = make(map[netip.Addr]int)
	}
	gate.heldBytes += bytes
	gate.clientHeldBytes[lease.client] += bytes
	gate.peakHeldBytes = max(gate.peakHeldBytes, gate.heldBytes)
	lease.bytes += bytes
	return true
}

func (lease *heldByteLease) release(bytes int) {
	if bytes <= 0 {
		return
	}
	gate := lease.gate
	gate.mu.Lock()
	defer gate.mu.Unlock()
	gate.heldBytes -= bytes
	gate.clientHeldBytes[lease.client] -= bytes
	lease.bytes -= bytes
	if gate.clientHeldBytes[lease.client] == 0 {
		delete(gate.clientHeldBytes, lease.client)
	}
}

func (lease *heldByteLease) close() { lease.once.Do(func() { lease.release(lease.bytes) }) }
