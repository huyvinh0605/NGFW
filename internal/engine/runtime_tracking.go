package engine

import (
	"maps"
	"net"
	"net/netip"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

// SystemHostAddresses includes addresses supplied by the OS (for example DHCP)
// that may not be part of the firewall's configured interfaces.
func SystemHostAddresses() ([]netip.Addr, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	result := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			result = append(result, prefix.Addr().Unmap())
		}
	}
	return result, nil
}

func (r *Runtime) SetHostAddressSource(source func() ([]netip.Addr, error)) {
	r.mu.Lock()
	r.hostAddressSource = source
	r.mu.Unlock()
	r.refreshHostAddresses()
}

func (r *Runtime) refreshHostAddresses() {
	r.mu.RLock()
	source := r.hostAddressSource
	r.mu.RUnlock()
	if source == nil {
		return
	}
	addresses, err := source()
	if err != nil {
		return // Retain the last successful observation.
	}
	observed := make(map[netip.Addr]struct{}, len(addresses))
	for _, address := range addresses {
		if address.IsValid() {
			observed[address.Unmap().WithZone("")] = struct{}{}
		}
	}
	r.mu.Lock()
	if !maps.Equal(r.hostAddresses, observed) {
		r.hostAddresses = observed
		r.hostAddressGeneration++
	}
	r.mu.Unlock()
}

func (r *Runtime) localAddressLocked(program connectivity.Program, address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	_, observed := r.hostAddresses[address]
	return observed || program.InferAddressZone(address) == connectivity.ZoneLocal
}

// Use the original source (before SNAT) and the destination after DNAT.
// A published service on the firewall's WAN IP must remain FORWARD.
func observedPolicyTuple(record conntrack.Record) domain.Tuple {
	tuple := record.OriginalTuple
	if record.Presence.ReplyTuple && record.ReplyTuple != nil && record.ReplyTuple.Valid() {
		tuple.DstIP, tuple.DstPort = record.ReplyTuple.SrcIP, record.ReplyTuple.SrcPort
	}
	return tuple
}

func (r *Runtime) excludedSessionRecord(record conntrack.Record) bool {
	tuple := observedPolicyTuple(record)
	if !tuple.Valid() {
		return false
	}
	if tuple.SrcIP.IsLoopback() || tuple.DstIP.IsLoopback() {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	sourceLocal := r.localAddressLocked(r.program, tuple.SrcIP)
	destinationLocal := r.localAddressLocked(r.program, tuple.DstIP)
	// Remote clients of the management UI are real IN connections. Only
	// communication entirely inside this firewall is excluded from telemetry.
	return sourceLocal && destinationLocal
}

// Retire closing TCP INPUT telemetry for traffic addressed to the firewall.
// The reply tuple confirms the effective destination is this firewall, even
// when the original destination is a VIP.
func (r *Runtime) retireClosingInput(record conntrack.Record, now time.Time) bool {
	if !session.IsClosingTCPState(record.TCPState) {
		return false
	}
	if !record.OriginalTuple.Valid() {
		record.OriginalTuple = record.Identity.Original
	}
	if !record.Presence.ReplyTuple || record.ReplyTuple == nil || !record.ReplyTuple.Valid() {
		current, err := r.Store.ResolveIdentity(record.Identity)
		if err != nil || current.ReplyTuple == nil || !current.ReplyTuple.Valid() {
			return false // Unknown translated destination: retain until verified.
		}
		record.ReplyTuple, record.Presence.ReplyTuple = current.ReplyTuple, true
	}
	tuple := observedPolicyTuple(record)
	if !tuple.Valid() || tuple.Protocol != 6 {
		return false
	}
	r.mu.RLock()
	eligible := !r.localAddressLocked(r.program, tuple.SrcIP) && r.localAddressLocked(r.program, tuple.DstIP)
	r.mu.RUnlock()
	if !eligible {
		return false
	}
	id, retired := r.Store.RetireClosingTelemetry(record, now)
	if retired && id != "" {
		r.sessionUpdates.Forget(id)
	}
	return retired
}

func (r *Runtime) sessionMetadata(program connectivity.Program, value domain.RuntimeSession) (string, string, domain.ConnectionType) {
	sourceZone, destinationZone := inferSessionZones(program, value)
	tuple := policyTupleForSession(value)
	r.mu.RLock()
	sourceLocal := r.localAddressLocked(program, tuple.SrcIP)
	destinationLocal := r.localAddressLocked(program, tuple.DstIP)
	r.mu.RUnlock()
	kind := domain.ConnectionForward
	if sourceLocal {
		sourceZone, kind = connectivity.ZoneLocal, domain.ConnectionOut
	} else if destinationLocal {
		destinationZone, kind = connectivity.ZoneLocal, domain.ConnectionIn
	}
	return sourceZone, destinationZone, kind
}
