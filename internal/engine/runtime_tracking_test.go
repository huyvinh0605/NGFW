package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/session"
)

func trackingRuntime(t *testing.T, source conntrack.Source) *Runtime {
	t.Helper()
	program, err := connectivity.Compile(domain.Config{Interfaces: []domain.Interface{
		{ID: "wan", ZoneID: "wan", IPv4Addresses: []string{"192.0.2.2/24"}},
		{ID: "lan", ZoneID: "lan", IPv4Addresses: []string{"192.168.10.1/24"}},
		{ID: "dmz", ZoneID: "dmz", IPv4Addresses: []string{"10.20.0.1/24"}},
		{ID: "mgmt", ZoneID: "mgmt", Mode: domain.InterfaceManagement, IPv4Addresses: []string{"192.168.100.1/24"}},
	}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRuntime(source, program, 1, session.RuntimeLimits{MaxSessions: 100})
	r.SetHostAddressSource(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.5.138"), netip.MustParseAddr("2001:db8::1")}, nil
	})
	return r
}

func trackingRecord(source, destination string, port uint16, id uint32) conntrack.Record {
	original := domain.Tuple{Family: domain.FamilyIPv4, SrcIP: netip.MustParseAddr(source), DstIP: netip.MustParseAddr(destination), SrcPort: 40000, DstPort: port, Protocol: 6}
	if original.SrcIP.Is6() {
		original.Family = domain.FamilyIPv6
	}
	reply := original.Reverse()
	return conntrack.Record{Identity: domain.ConntrackIdentity{BootID: "test", Family: original.Family, ID: id, KernelStart: uint64(id), Original: original}, OriginalTuple: original, ReplyTuple: &reply,
		Presence: conntrack.Presence{ID: true, OriginalTuple: true, ReplyTuple: true}}
}

func TestConnectionTypesRespectNATAndHostAddresses(t *testing.T) {
	cases := []struct {
		name   string
		record conntrack.Record
		kind   domain.ConnectionType
	}{
		{"forward", trackingRecord("192.168.10.10", "10.20.0.10", 443, 1), domain.ConnectionForward},
		{"input-ssh", trackingRecord("192.168.100.254", "192.168.100.1", 22, 2), domain.ConnectionIn},
		{"input-web", trackingRecord("192.168.100.254", "192.168.100.1", 5173, 8), domain.ConnectionIn},
		{"output-lan", trackingRecord("192.168.10.1", "192.168.10.10", 443, 9), domain.ConnectionOut},
		{"output-dhcp-address", trackingRecord("192.168.5.138", "185.125.190.57", 123, 3), domain.ConnectionOut},
		{"ipv6-input", trackingRecord("2001:db8::2", "2001:db8::1", 22, 4), domain.ConnectionIn},
		{"remote-port-5173-stays-forward", trackingRecord("192.168.10.10", "10.20.0.10", 5173, 5), domain.ConnectionForward},
	}
	dnat := trackingRecord("192.0.2.1", "192.0.2.2", 5173, 6)
	dnat.ReplyTuple.SrcIP, dnat.ReplyTuple.SrcPort = netip.MustParseAddr("10.20.0.10"), 443
	cases = append(cases, struct {
		name   string
		record conntrack.Record
		kind   domain.ConnectionType
	}{"dnat-published-service", dnat, domain.ConnectionForward})
	snat := trackingRecord("192.168.10.10", "203.0.113.10", 443, 7)
	snat.ReplyTuple.DstIP = netip.MustParseAddr("192.0.2.2")
	cases = append(cases, struct {
		name   string
		record conntrack.Record
		kind   domain.ConnectionType
	}{"snat-not-output", snat, domain.ConnectionForward})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := trackingRuntime(t, nil)
			r.applyRecord(tc.record, time.Now().UTC(), conntrack.EventNew, true)
			values := r.Store.List()
			if len(values) != 1 || values[0].ConnectionType != tc.kind {
				t.Fatalf("wanted %s, got %+v", tc.kind, values)
			}
			if tc.kind != domain.ConnectionForward && values[0].Decision != "" {
				t.Fatal("local session received a forward policy decision")
			}
			service := &RuntimeServiceAdapter{Runtime: r}
			page, err := service.ListSessions(context.Background(), domain.SessionQuery{ConnectionType: tc.kind})
			if err != nil || page.Total != 1 {
				t.Fatalf("filtered page=%+v error=%v", page, err)
			}
		})
	}
}

func TestInternalFlowsDoNotEnterStoreHistoryOrEventQueue(t *testing.T) {
	source := conntrack.NewFakeSource(20)
	r := trackingRuntime(t, source)
	ignored := []conntrack.Record{
		trackingRecord("127.0.0.1", "127.0.0.1", 8080, 11),
		trackingRecord("::1", "::1", 8080, 12),
		trackingRecord("192.168.100.1", "192.168.100.1", 5173, 14),
	}
	for _, record := range ignored {
		source.SetSnapshot(record)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	for _, record := range ignored {
		for _, kind := range []conntrack.EventKind{conntrack.EventNew, conntrack.EventUpdate, conntrack.EventDestroy} {
			if !((runtimeSink{r}).TryEnqueue(conntrack.Event{Kind: kind, Record: record})) {
				t.Fatal("excluded flow consumed event queue capacity")
			}
		}
	}
	r.resync(source, ctx)
	events, _, _ := r.Events.Read(0, 200)
	for _, event := range events {
		if event.SessionID != "" {
			t.Fatalf("excluded flow emitted event %+v", event)
		}
	}
	if len(r.Store.List()) != 0 || len(r.queue) != 0 {
		t.Fatalf("excluded flows retained: active=%d queue=%d", len(r.Store.List()), len(r.queue))
	}
	for _, record := range ignored {
		if recent, _ := r.Store.ResolveRecent(flow.Key{Tuple: record.OriginalTuple}, time.Time{}, 8); len(recent) != 0 {
			t.Fatal("excluded flow retained closed history")
		}
	}
}

func TestPartialLocalFlowIsForgottenWhenEffectiveEndpointArrives(t *testing.T) {
	r := trackingRuntime(t, nil)
	record := trackingRecord("192.168.100.1", "192.0.2.1", 443, 22)
	record.ReplyTuple.SrcIP = netip.MustParseAddr("192.168.100.1")
	partial := record
	partial.ReplyTuple, partial.Presence.ReplyTuple = nil, false
	r.applyRecord(partial, time.Now().UTC(), conntrack.EventNew, true)
	if len(r.Store.List()) != 1 {
		t.Fatal("unverified DNAT endpoint must not be discarded prematurely")
	}
	r.applyRecord(record, time.Now().UTC(), conntrack.EventUpdate, true)
	recent, _ := r.Store.ResolveRecent(flow.Key{Tuple: record.OriginalTuple}, time.Time{}, 8)
	if len(r.Store.List()) != 0 || len(recent) != 0 {
		t.Fatal("confirmed host-to-host telemetry remained in store/history")
	}
}

func TestConnectionTypeFilterRunsBeforePagination(t *testing.T) {
	r := trackingRuntime(t, nil)
	for index, record := range []conntrack.Record{
		trackingRecord("192.168.100.254", "192.168.100.1", 22, 31),
		trackingRecord("192.168.10.10", "10.20.0.10", 443, 32),
		trackingRecord("192.168.10.11", "10.20.0.10", 443, 33),
	} {
		r.applyRecord(record, time.Now().Add(time.Duration(index)*time.Second), conntrack.EventNew, true)
	}
	service := &RuntimeServiceAdapter{Runtime: r}
	page, err := service.ListSessions(context.Background(), domain.SessionQuery{ConnectionType: domain.ConnectionForward, PageSize: 1})
	if err != nil || page.Total != 2 || !page.HasMore || len(page.Items) != 1 || page.Items[0].ConnectionType != domain.ConnectionForward {
		t.Fatalf("page=%+v error=%v", page, err)
	}
}
