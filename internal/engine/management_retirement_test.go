package engine

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/session"
)

func TestClosingInputRetirementScopeAndTCPStates(t *testing.T) {
	for _, state := range []string{"SYN_SENT", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE"} {
		for _, direction := range []string{"mgmt-input", "unknown-input", "lan-input", "output", "forward", "management-forward", "management-dnat", "unknown-dnat"} {
			t.Run(direction+"/"+state, func(t *testing.T) {
				r := trackingRuntime(t, nil)
				record := trackingRecord("192.168.100.254", "192.168.100.1", 5173, 71)
				switch direction {
				case "lan-input":
					record = trackingRecord("192.168.10.10", "192.168.10.1", 443, 72)
				case "output":
					record = trackingRecord("192.168.100.1", "192.168.100.254", 443, 73)
				case "forward":
					record = trackingRecord("192.168.10.10", "10.20.0.10", 443, 74)
				case "management-forward":
					record = trackingRecord("192.168.100.254", "10.20.0.10", 443, 75)
				case "management-dnat":
					record.ReplyTuple.SrcIP = netip.MustParseAddr("10.20.0.10")
				case "unknown-input", "unknown-dnat":
					r.SetHostAddressSource(func() ([]netip.Addr, error) {
						return []netip.Addr{netip.MustParseAddr("169.254.81.2")}, nil
					})
					record = trackingRecord("169.254.81.1", "169.254.81.2", 5173, 76)
				}
				if direction == "unknown-dnat" {
					record.ReplyTuple.SrcIP = netip.MustParseAddr("10.20.0.10")
				}
				record.TCPState = state
				r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
				want := 1
				input := direction == "mgmt-input" || direction == "unknown-input" || direction == "lan-input"
				if input && state != "SYN_SENT" && state != "ESTABLISHED" {
					want = 0
				}
				if got := len(r.Store.List()); got != want {
					t.Fatalf("retained %d, want %d", got, want)
				}
			})
		}
	}
}

func TestManagementRetirementUsesConfiguredZoneAndIPv6(t *testing.T) {
	program, err := connectivity.Compile(domain.Config{Interfaces: []domain.Interface{
		{ID: "admin", ZoneID: "admin-net", Mode: domain.InterfaceManagement, IPv6Addresses: []string{"2001:db8:100::1/64"}},
	}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRuntime(nil, program, 1, session.RuntimeLimits{})
	record := trackingRecord("2001:db8:100::2", "2001:db8:100::1", 22, 81)
	record.TCPState = "TIME_WAIT"
	r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
	if len(r.Store.List()) != 0 {
		t.Fatal("configured management zone was not recognized")
	}
}

func TestUnknownInputRetirementRemovesIndexesAndWatchWithoutEvents(t *testing.T) {
	r := trackingRuntime(t, nil)
	record := trackingRecord("169.254.81.1", "192.168.100.1", 5173, 82)
	record.TCPState = "ESTABLISHED"
	r.applyRecord(record, time.Now().UTC(), conntrack.EventNew, true)
	value := r.Store.List()[0]
	if value.ConnectionType != domain.ConnectionIn || value.SourceZone != connectivity.ZoneUnknown || value.DestinationZone != connectivity.ZoneLocal {
		t.Fatalf("expected unknown-to-local INPUT, got %s %s -> %s", value.ConnectionType, value.SourceZone, value.DestinationZone)
	}
	if _, err := r.sessionUpdates.Read(value, 0, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	before, _, _ := r.Events.Read(0, 100)
	record.TCPState = "CLOSE_WAIT"
	r.applyEvent(conntrack.Event{Kind: conntrack.EventUpdate, Record: record})
	if _, ok := r.Store.Get(value.SessionID); ok || len(r.Store.List()) != 0 {
		t.Fatal("terminal unknown INPUT session remained active")
	}
	if _, err := r.Store.Resolve(flow.Key{Tuple: record.OriginalTuple}); err == nil {
		t.Fatal("tuple index remained")
	}
	if recent, _ := r.Store.ResolveRecent(flow.Key{Tuple: record.OriginalTuple}, time.Time{}, 8); len(recent) != 0 {
		t.Fatal("full closed snapshot was retained")
	}
	if len(r.sessionUpdates.Active(time.Now().UTC())) != 0 {
		t.Fatal("private watch cache remained")
	}
	// A late sparse UPDATE and the later DESTROY must not recreate a session
	// or emit a second lifecycle event.
	record.TCPState = ""
	record.Identity.KernelStart = 0
	r.applyEvent(conntrack.Event{Kind: conntrack.EventUpdate, Record: record})
	r.applyEvent(conntrack.Event{Kind: conntrack.EventDestroy, Record: record})
	after, _, _ := r.Events.Read(0, 100)
	if len(r.Store.List()) != 0 || len(after) != len(before) {
		t.Fatal("retirement emitted events or resurrected a session")
	}
}

func TestManagementRetirementStartupResyncAndQuery(t *testing.T) {
	source := conntrack.NewFakeSource(16)
	r := trackingRuntime(t, source)
	terminal := trackingRecord("192.168.100.254", "192.168.100.1", 5173, 83)
	terminal.TCPState = "TIME_WAIT"
	source.SetSnapshot(terminal)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	for i := 0; i < 3; i++ {
		r.resync(source, ctx)
		if len(r.Store.List()) != 0 {
			t.Fatal("dump resurrected terminal management flow")
		}
	}
	active := trackingRecord("192.168.100.254", "192.168.100.1", 22, 84)
	active.TCPState = "ESTABLISHED"
	active.Presence.Timestamp = true
	r.applyRecord(active, time.Now().UTC(), conntrack.EventNew, true)
	value := r.Store.List()[0]
	active.TCPState = "CLOSE"
	source.SetSnapshot(active)
	_, err := (&RuntimeServiceAdapter{Runtime: r}).GetSession(ctx, value.SessionID)
	if !errors.Is(err, session.ErrSessionMissing) || len(r.Store.List()) != 0 {
		t.Fatalf("targeted Get retained terminal session: %v", err)
	}
}

func TestManagementRetirementNeedsEffectiveDestinationEvidence(t *testing.T) {
	r := trackingRuntime(t, nil)
	record := trackingRecord("192.168.100.254", "192.168.100.1", 5173, 85)
	record.TCPState = "TIME_WAIT"
	partial := record
	partial.ReplyTuple, partial.Presence.ReplyTuple = nil, false
	r.applyRecord(partial, time.Now().UTC(), conntrack.EventNew, true)
	if len(r.Store.List()) != 1 {
		t.Fatal("unverified destination was discarded")
	}
	r.applyRecord(record, time.Now().UTC(), conntrack.EventUpdate, true)
	if len(r.Store.List()) != 0 {
		t.Fatal("verified terminal INPUT was retained")
	}
}
