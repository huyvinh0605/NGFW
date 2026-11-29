package wan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

const testBoot = "12345678-1234-1234-1234-123456789abc"

func wanFixture() domain.Config {
	c := domain.Config{Zones: []domain.Zone{{ID: "wan"}, {ID: "mgmt"}}, Interfaces: []domain.Interface{
		{ID: "a", SystemName: "uplinkA", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"192.0.2.2/30"}},
		{ID: "b", SystemName: "uplinkB", ZoneID: "wan", Mode: domain.InterfaceL3, AdminState: true, IPv4Addresses: []string{"198.51.100.2/30"}},
		{ID: "m", SystemName: "mgmt0", ZoneID: "mgmt", Mode: domain.InterfaceManagement, AdminState: true, IPv4Addresses: []string{"192.168.100.1/24"}},
	}}
	af := domain.BGPAddressFamily{Family: "IPV4_UNICAST", ImportRouteMap: "import", ExportRouteMap: "export"}
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true,
		Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"},
			BGP: &domain.BGPConfig{Enabled: true, LocalASN: 65000, MaxPaths: 2, Neighbors: []domain.BGPNeighbor{
				{ID: "peerA", Address: "192.0.2.1", RemoteASN: 65001, InterfaceID: "a", UpdateSource: "192.0.2.2", BFDProfileID: "fast", AF: af},
				{ID: "peerB", Address: "198.51.100.1", RemoteASN: 65001, InterfaceID: "b", UpdateSource: "198.51.100.2", BFDProfileID: "fast", AF: af},
			}},
			BFD: domain.BFDConfig{Enabled: true, Profiles: []domain.BFDProfile{{ID: "fast", TransmitMS: 300, ReceiveMS: 300, Multiplier: 3}}},
			Policy: domain.RoutePolicy{PrefixLists: []domain.PrefixList{{ID: "remote", Entries: []domain.PrefixListEntry{{Sequence: 10, Action: "PERMIT", Prefix: "203.0.113.0/24"}}}}, RouteMaps: []domain.RouteMap{
				{ID: "import", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "PERMIT", PrefixListID: "remote"}}},
				{ID: "export", Entries: []domain.RouteMapEntry{{Sequence: 10, Action: "DENY"}}},
			}},
		},
		WAN: &domain.WANMultiLinkConfig{Enabled: true, Mode: "FRR_ECMP", Paths: []domain.WANPath{{ID: "pathA", InterfaceID: "a", NeighborID: "peerA"}, {ID: "pathB", InterfaceID: "b", NeighborID: "peerB"}}, Prefixes: []string{"203.0.113.0/24"}},
	}
	return c
}

func kernelFixture() resources.KernelSnapshot {
	return resources.KernelSnapshot{Links: []resources.Link{{Index: 11, Name: "uplinkA", Flags: []string{"UP"}, MAC: "02:00:00:00:00:01"}, {Index: 12, Name: "uplinkB", Flags: []string{"UP"}, MAC: "02:00:00:00:00:02"}}, Addresses: []resources.Address{{IfIndex: 11, Prefix: "192.0.2.2/30"}, {IfIndex: 12, Prefix: "198.51.100.2/30"}}, Routes: []resources.Route{{Key: resources.RouteKey{Family: 4, Table: 254, Type: 1, Prefix: "203.0.113.0/24"}, Protocol: 186, NextHops: []resources.NextHop{{Device: "uplinkA", Gateway: "192.0.2.1", Weight: 1}, {Device: "uplinkB", Gateway: "198.51.100.1", Weight: 1}}}}}
}

type kernelFunc func(context.Context) (resources.KernelSnapshot, error)

func (f kernelFunc) Observe(ctx context.Context) (resources.KernelSnapshot, error) { return f(ctx) }

type testSysctl struct {
	values map[string]string
	writes []string
	before func(string, string) error
	reads  int
}

func (s *testSysctl) Read(ctx context.Context, key string) (string, error) {
	s.reads++
	return s.values[key], ctx.Err()
}
func (s *testSysctl) Write(ctx context.Context, key, value string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if s.before != nil {
		if e := s.before(key, value); e != nil {
			return e
		}
	}
	s.writes = append(s.writes, key)
	s.values[key] = value
	return nil
}

func leaseFixture(t *testing.T) (*SysctlLease, *testSysctl, *resources.KernelSnapshot) {
	t.Helper()
	s := &testSysctl{values: map[string]string{hashKey: "0", allFilterKey: "1", filterKey("uplinkA"): "1", filterKey("uplinkB"): "0"}}
	k := kernelFixture()
	l, e := NewSysctlLease(LeaseOptions{JournalPath: filepath.Join(t.TempDir(), "private", "lease.json"), Access: s, Kernel: kernelFunc(func(ctx context.Context) (resources.KernelSnapshot, error) { return k, ctx.Err() }), BootID: func() (string, error) { return testBoot, nil }})
	if e != nil {
		t.Fatal(e)
	}
	return l, s, &k
}

func TestLeaseWALPrecedesWriteAndRestoresExactBaseline(t *testing.T) {
	l, s, _ := leaseFixture(t)
	c := wanFixture()
	if issues := config.ValidateNetworkServices(c); len(issues) != 0 {
		t.Fatal(issues)
	}
	r, e := l.Prepare(context.Background(), c, 7)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.writes) != 0 {
		t.Fatal("Prepare mutated sysctls")
	}
	if _, e := os.Stat(l.opts.JournalPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("Prepare created journal", e)
	}
	s.before = func(string, string) error {
		w, exists, e := l.load()
		if e != nil || !exists || w.Phase != "APPLYING" {
			t.Fatal("write preceded durable WAL", w, exists, e)
		}
		return nil
	}
	if e := l.Apply(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if len(s.writes) != 3 || s.values[allFilterKey] != "1" {
		t.Fatal(s.values, s.writes)
	}
	if e := l.Apply(context.Background(), r); e != nil || len(s.writes) != 3 {
		t.Fatal("non-idempotent apply", e)
	}
	s.before = nil
	if e := l.Restore(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if s.values[hashKey] != "0" || s.values[filterKey("uplinkA")] != "1" || s.values[filterKey("uplinkB")] != "0" {
		t.Fatal(s.values)
	}
	if _, e := os.Stat(l.opts.JournalPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}

func TestSysctlLeaseDoesNotOverwriteForeignDrift(t *testing.T) {
	l, s, _ := leaseFixture(t)
	r, e := l.Prepare(context.Background(), wanFixture(), 8)
	if e != nil {
		t.Fatal(e)
	}
	if e := l.Apply(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	s.values[filterKey("uplinkB")] = "1" // neither original 0 nor leased 2
	n := len(s.writes)
	if e := l.Restore(context.Background(), r); e == nil || len(s.writes) != n {
		t.Fatal("drift was overwritten", e, s.writes)
	}
	if _, e := os.Stat(l.opts.JournalPath); e != nil {
		t.Fatal("lost conflict evidence", e)
	}
	s.values[filterKey("uplinkB")] = "2"
	restarted, e := NewSysctlLease(l.opts)
	if e != nil {
		t.Fatal(e)
	}
	if e := restarted.Recover(context.Background()); e != nil {
		t.Fatal(e)
	}
	if s.values[hashKey] != "0" {
		t.Fatal(s.values)
	}
}

func TestLeasePartialWriteCrashRecoveryAndScopeFences(t *testing.T) {
	for _, tc := range []string{"crash", "boot", "link", "global"} {
		t.Run(tc, func(t *testing.T) {
			l, s, k := leaseFixture(t)
			r, e := l.Prepare(context.Background(), wanFixture(), 9)
			if e != nil {
				t.Fatal(e)
			}
			s.before = func(key, stringValue string) error {
				if key == filterKey("uplinkA") {
					return errors.New("simulated process loss")
				}
				return nil
			}
			if e := l.Apply(context.Background(), r); e == nil {
				t.Fatal("expected partial apply")
			}
			s.before = nil
			switch tc {
			case "boot":
				l.opts.BootID = func() (string, error) { return "aaaaaaaa-1234-1234-1234-123456789abc", nil }
			case "link":
				k.Links[0].Index++
			case "global":
				s.values[allFilterKey] = "2"
			}
			restarted, e := NewSysctlLease(l.opts)
			if e != nil {
				t.Fatal(e)
			}
			n := len(s.writes)
			e = restarted.Recover(context.Background())
			if tc == "crash" {
				if e != nil || s.values[hashKey] != "0" {
					t.Fatal(e, s.values)
				}
			} else if e == nil || len(s.writes) != n {
				t.Fatal("lost ownership fence", e)
			}
		})
	}
}

func TestLeaseDisabledAndManagementHaveNoSideEffects(t *testing.T) {
	l, s, _ := leaseFixture(t)
	c := wanFixture()
	c.NetworkServices.WAN.Enabled = false
	r, e := l.Prepare(context.Background(), c, 7)
	if e != nil {
		t.Fatal(e)
	}
	if e := l.Apply(context.Background(), r); e != nil {
		t.Fatal(e)
	}
	if s.reads != 0 || len(s.writes) != 0 {
		t.Fatal("disabled lease accessed sysctls")
	}
	c = wanFixture()
	c.Interfaces[0].SystemName = "mgmt0"
	if _, e := l.Prepare(context.Background(), c, 8); e == nil {
		t.Fatal("management alias accepted")
	}
	if len(s.writes) != 0 {
		t.Fatal("invalid lease mutated")
	}
}

type testClock struct {
	mu   sync.Mutex
	now  time.Time
	mono int64
}

func newClock() *testClock {
	return &testClock{now: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), mono: int64(time.Hour)}
}
func (c *testClock) Now() time.Time    { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) BoottimeNS() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.mono }
func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.mono += int64(d)
}

func TestLeaseReceiptTamperAndCancelledApply(t *testing.T) {
	l, s, _ := leaseFixture(t)
	r, e := l.Prepare(context.Background(), wanFixture(), 7)
	if e != nil {
		t.Fatal(e)
	}
	copy := r
	copy.Entries = append([]SysctlLeaseRecord(nil), r.Entries...)
	copy.Entries[1].Before = "0"
	if e := l.Apply(context.Background(), copy); e == nil {
		t.Fatal("tampered preflight accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := l.Apply(ctx, r); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(s.writes, []string(nil)) {
		t.Fatal(s.writes)
	}
}

func TestLeasePreparedHandleExpiresWithoutMutation(t *testing.T) {
	l, s, _ := leaseFixture(t)
	clock := newClock()
	l.opts.Clock = clock
	r, e := l.Prepare(context.Background(), wanFixture(), 7)
	if e != nil {
		t.Fatal(e)
	}
	clock.advance(6 * time.Minute)
	if e := l.Apply(context.Background(), r); e == nil || len(s.writes) != 0 {
		t.Fatal("expired authority used", e)
	}
}
