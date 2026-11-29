package status

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type testClock struct {
	mu      sync.Mutex
	elapsed time.Duration
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC).Add(c.elapsed)
}
func (c *testClock) BoottimeNS() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return int64(time.Second + c.elapsed)
}
func (c *testClock) advance(d time.Duration) { c.mu.Lock(); c.elapsed += d; c.mu.Unlock() }

func fixture(clock *testClock, generation uint64, count int) Snapshot {
	s := Snapshot{Generation: generation, ObservedAt: clock.Now(), Views: []View{{Subsystem: "routing", Name: "routes", Status: domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: true, State: "READY"}}}}
	for i := count - 1; i >= 0; i-- {
		s.Views[0].Items = append(s.Views[0].Items, domain.NetworkStatusItem{Kind: "route", Route: &domain.RouteStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: fmt.Sprintf("route-%04d", i), Generation: generation, ObservedAt: s.ObservedAt}, Prefix: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), Source: "BGP", Nexthops: []domain.NextHopStatus{{Gateway: "192.0.2.1", Active: true}}}})
	}
	return s
}

func mustCache(t *testing.T, clock *testClock) *Cache {
	t.Helper()
	c, err := New(clock)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func mustPublish(t *testing.T, c *Cache, s Snapshot) {
	t.Helper()
	if err := c.Publish(s); err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, c *Cache, q domain.NetworkStatusQuery) domain.NetworkStatusPage {
	t.Helper()
	p, err := c.Status(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if err = domain.ValidateNetworkStatusPage(q, p); err != nil {
		t.Fatal("invalid cache output", err)
	}
	return p
}
func routeQuery(limit int) domain.NetworkStatusQuery {
	return domain.NetworkStatusQuery{Subsystem: "routing", View: "routes", Limit: limit}
}

func TestSnapshotsAreDetachedSortedAndPinnedAcrossRefresh(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	s := fixture(clock, 1, 3)
	mustPublish(t, c, s)
	s.Views[0].Items[2].Route.Prefix = "changed by producer"
	s.Views[0].Items[2].Route.Nexthops[0].Gateway = "changed by producer"
	q := routeQuery(1)
	first := read(t, c, q)
	if first.Items[0].Record().ID != "route-0000" || first.Items[0].Route.Prefix != "10.0.0.0/24" {
		t.Fatal(first)
	}
	first.Items[0].Route.Nexthops[0].Gateway = "changed by reader"
	first.Items[0].Record().Reason = "changed by reader"
	again := read(t, c, q)
	if again.Items[0].Route.Nexthops[0].Gateway != "192.0.2.1" || again.Items[0].Record().Reason != "" {
		t.Fatal("reader modified retained snapshot")
	}
	// Knowing the public query hash does not authorize an unissued continuation.
	raw, _ := base64.RawURLEncoding.DecodeString(first.NextCursor)
	var forged cursor
	_ = json.Unmarshal(raw, &forged)
	forged.Offset = 2
	raw, _ = json.Marshal(forged)
	forgedQuery := q
	forgedQuery.Cursor = base64.RawURLEncoding.EncodeToString(raw)
	if _, err := c.Status(context.Background(), forgedQuery); !errors.Is(err, domain.ErrNetworkStatusQuery) {
		t.Fatal("rewritten cursor accepted", err)
	}
	clock.advance(time.Second)
	replacement := fixture(clock, 1, 2)
	replacement.Views[0].Items[0].Route.Prefix = "203.0.113.0/24"
	mustPublish(t, c, replacement)
	q.Cursor = first.NextCursor
	second := read(t, c, q)
	if second.SnapshotID != first.SnapshotID || second.Items[0].Record().ID != "route-0001" || second.Items[0].Route.Prefix != "10.0.1.0/24" {
		t.Fatal("pagination mixed snapshots", second)
	}
	changed := q
	changed.Filter = "10.0.1.0/24"
	if _, err := c.Status(context.Background(), changed); !errors.Is(err, domain.ErrNetworkStatusQuery) {
		t.Fatal("cursor accepted another filter", err)
	}
	changed = q
	changed.View = "bgp-neighbors"
	if _, err := c.Status(context.Background(), changed); !errors.Is(err, domain.ErrNetworkStatusQuery) {
		t.Fatal("cursor accepted another view", err)
	}
	if err := c.Invalidate(2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background(), q); !errors.Is(err, domain.ErrNetworkCursorExpired) {
		t.Fatal("cursor survived generation transition", err)
	}
	if _, err := c.Status(context.Background(), routeQuery(1)); !errors.Is(err, domain.ErrNetworkStatusUnavailable) {
		t.Fatal("served previous generation", err)
	}
	if err := c.Publish(replacement); !errors.Is(err, domain.ErrNetworkStatusQuery) {
		t.Fatal("late previous-generation publisher accepted", err)
	}
}

func TestPinnedCursorTTLDoesNotExtendOnReadsAndCapacityIsExplicit(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	q := routeQuery(1)
	var first domain.NetworkStatusPage
	for i := 0; i < MaxPinned; i++ {
		mustPublish(t, c, fixture(clock, 1, 3))
		p := read(t, c, q)
		if i == 0 {
			first = p
		}
		clock.advance(time.Second)
	}
	mustPublish(t, c, fixture(clock, 1, 3))
	if _, err := c.Status(context.Background(), q); !errors.Is(err, domain.ErrNetworkStatusCapacity) {
		t.Fatal("pin limit not enforced", err)
	}
	// A complete single-page query does not reserve a pagination slot.
	if p := read(t, c, routeQuery(10)); len(p.Items) != 3 || p.HasMore {
		t.Fatal(p)
	}
	clock.advance(25 * time.Second)
	q.Cursor = first.NextCursor
	read(t, c, q)
	clock.advance(time.Second)
	if _, err := c.Status(context.Background(), q); !errors.Is(err, domain.ErrNetworkCursorExpired) {
		t.Fatal("read extended cursor TTL", err)
	}
	q.Cursor = ""
	read(t, c, q)
	if len(c.pins) > MaxPinned {
		t.Fatal("unbounded pin retention")
	}
}

func TestIssuedContinuationMetadataIsBounded(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	s := fixture(clock, 1, 600)
	for _, item := range s.Views[0].Items {
		item.Route.Source = "BGP_ACCEPTED"
	}
	for _, peer := range []string{"peer-A", "peer-B"} {
		v := s.Views[0]
		v.Name, v.PeerID = "bgp-accepted", peer
		s.Views = append(s.Views, v)
	}
	mustPublish(t, c, s)
	count := 0
	for _, q := range []domain.NetworkStatusQuery{routeQuery(1), {Subsystem: "routing", View: "bgp-accepted", Filter: "peer-A"}, {Subsystem: "routing", View: "bgp-accepted", Filter: "peer-B"}} {
		for limit := 1; limit <= domain.NetworkStatusMaxPage; limit++ {
			q.Limit = limit
			_, err := c.Status(context.Background(), q)
			if count < MaxCursors && err != nil {
				t.Fatal(err)
			}
			if count >= MaxCursors && !errors.Is(err, domain.ErrNetworkStatusCapacity) {
				t.Fatal("unbounded cursor metadata", err)
			}
			count++
		}
	}
	if len(c.issued) != MaxCursors || len(c.pins) != 1 {
		t.Fatal(len(c.issued), len(c.pins))
	}
	clock.advance(CursorTTL)
	read(t, c, routeQuery(200))
	if len(c.issued) != 1 || len(c.pins) != 1 {
		t.Fatal("expired cursor metadata not reclaimed")
	}
}

func TestExpiredCursorNeverRevivesWhenSameSnapshotIsPinnedAgain(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	mustPublish(t, c, fixture(clock, 1, 3))
	q := routeQuery(1)
	first := read(t, c, q)
	clock.advance(CursorTTL)
	reissued := read(t, c, q)
	if first.SnapshotID != reissued.SnapshotID || first.NextCursor == reissued.NextCursor {
		t.Fatal("pin lifetime was not distinguished")
	}
	q.Cursor = first.NextCursor
	if _, err := c.Status(context.Background(), q); !errors.Is(err, domain.ErrNetworkCursorExpired) {
		t.Fatal("expired cursor revived", err)
	}
	q.Cursor = reissued.NextCursor
	if p := read(t, c, q); p.Items[0].Record().ID != "route-0001" {
		t.Fatal(p)
	}
}

func TestStaleObservationClearsHealthAndVIPAssertions(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	s := fixture(clock, 7, 0)
	s.Views = []View{{Subsystem: "ha", Name: "groups", Status: domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: true, State: "READY"}, Items: []domain.NetworkStatusItem{{Kind: "vrrp_group", VRRPGroup: &domain.VRRPGroupStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: "vip", Generation: 7, ObservedAt: s.ObservedAt}, State: "MASTER", VIPPresent: true, Addresses: []string{"10.0.0.2/24"}}}}}}
	mustPublish(t, c, s)
	q := domain.NetworkStatusQuery{Subsystem: "ha"}
	fresh := read(t, c, q)
	if fresh.Items[0].VRRPGroup.State != "MASTER" {
		t.Fatal(fresh)
	}
	clock.advance(HAFreshness)
	stale := read(t, c, q)
	if stale.Status.State != "UNKNOWN" || stale.Status.Reachable || stale.Status.Applied || stale.Status.Operational || !stale.Status.Configured || !stale.Items[0].Record().Stale || stale.Items[0].VRRPGroup.State != "UNKNOWN" || stale.Items[0].VRRPGroup.VIPPresent {
		t.Fatal("stale status retained positive assertions", stale)
	}
	// Clearing the returned fields has not mutated the immutable stored record.
	if c.latest.Views[0].Items[0].VRRPGroup.State != "MASTER" {
		t.Fatal("stale projection mutated cache")
	}
	for i := 0; i < 100; i++ {
		read(t, c, q)
	}
	if c.serial != 1 || len(c.pins) != 0 {
		t.Fatal("polling created history")
	}
}

func TestCacheRejectsInvalidAndOversizedObservations(t *testing.T) {
	clock := &testClock{}
	tests := []struct {
		name   string
		change func(*Snapshot)
		want   error
	}{
		{"generation", func(s *Snapshot) { s.Views[0].Items[0].Record().Generation++ }, domain.ErrNetworkStatusQuery},
		{"kind", func(s *Snapshot) { s.Views[0].Name = "backends" }, domain.ErrNetworkStatusQuery},
		{"duplicate-row", func(s *Snapshot) { s.Views[0].Items = append(s.Views[0].Items, s.Views[0].Items[0]) }, domain.ErrNetworkStatusQuery},
		{"duplicate-view", func(s *Snapshot) { s.Views = append(s.Views, s.Views[0]) }, domain.ErrNetworkStatusQuery},
		{"future", func(s *Snapshot) { s.ObservedAt = s.ObservedAt.Add(time.Second) }, domain.ErrNetworkStatusQuery},
		{"future-row", func(s *Snapshot) { s.Views[0].Items[0].Record().ObservedAt = s.ObservedAt.Add(time.Second) }, domain.ErrNetworkStatusQuery},
		{"oversized-row", func(s *Snapshot) { s.Views[0].Items[0].Record().Reason = strings.Repeat("x", MaxRowBytes) }, domain.ErrNetworkStatusCapacity},
		{"wrong-union", func(s *Snapshot) { s.Views[0].Items[0].Kind = "wan_path" }, domain.ErrNetworkStatusQuery},
		{"unknown-state", func(s *Snapshot) { s.Views[0].Status.State = "probably fine" }, domain.ErrNetworkStatusQuery},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mustCache(t, clock)
			s := fixture(clock, 1, 1)
			tt.change(&s)
			if err := c.Publish(s); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
			if c.latest != nil {
				t.Fatal("bad input published")
			}
		})
	}
	c := mustCache(t, clock)
	if err := c.Publish(fixture(clock, 1, MaxItems+1)); !errors.Is(err, domain.ErrNetworkStatusCapacity) {
		t.Fatal("aggregate record bound", err)
	}
	s := fixture(clock, 1, MaxItems)
	for _, item := range s.Views[0].Items {
		item.Record().Reason = strings.Repeat("x", 1024)
	}
	if err := c.Publish(s); !errors.Is(err, domain.ErrNetworkStatusCapacity) {
		t.Fatal("aggregate byte bound", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Status(ctx, routeQuery(1)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestPeerRIBViewsNeverSubstituteAnotherPeer(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	s := fixture(clock, 1, 1)
	s.Views[0].Name = "bgp-accepted"
	s.Views[0].PeerID = "peer-A"
	s.Views[0].Items[0].Route.Source = "BGP_ACCEPTED"
	mustPublish(t, c, s)
	q := domain.NetworkStatusQuery{Subsystem: "routing", View: "bgp-accepted", Filter: "peer-A"}
	read(t, c, q)
	q.Filter = "peer-B"
	if _, err := c.Status(context.Background(), q); !errors.Is(err, domain.ErrNetworkStatusUnavailable) {
		t.Fatal("another peer substituted", err)
	}
	s.Views[0].Items[0].Route.Source = "BGP_ADVERTISED"
	if err := c.Publish(s); !errors.Is(err, domain.ErrNetworkStatusQuery) {
		t.Fatal("wrong RIB provenance", err)
	}
}

func TestConcurrentReadersAndPublisherKeepImmutableSnapshots(t *testing.T) {
	clock := &testClock{}
	c := mustCache(t, clock)
	mustPublish(t, c, fixture(clock, 1, 3))
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				p, err := c.Status(context.Background(), routeQuery(10))
				if err != nil {
					t.Error(err)
					return
				}
				p.Items[0].Route.Nexthops[0].Gateway = "reader-owned"
			}
		}()
	}
	for i := 0; i < 30; i++ {
		mustPublish(t, c, fixture(clock, 1, 3))
	}
	wg.Wait()
	if read(t, c, routeQuery(10)).Items[0].Route.Nexthops[0].Gateway != "192.0.2.1" {
		t.Fatal("race modified cache")
	}
}

func TestRuntimeCapabilitiesRemainUnprobedDetachedAndReadOnly(t *testing.T) {
	caps := domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}, ComponentVersions: map[string]string{}, Limits: map[string]uint64{"page": 200}}
	r, err := NewRuntime(&testClock{}, caps)
	if err != nil {
		t.Fatal(err)
	}
	caps.Supported[0] = "producer mutation"
	caps.Limits["page"] = 999
	a, err := r.NetworkServicesCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.Supported[0] = "reader mutation"
	a.Limits["page"] = 999
	b, err := r.NetworkServicesCapabilities(context.Background())
	if err != nil || b.Supported[0] != "routing" || b.Limits["page"] != 200 || b.Probed || b.ProductionReady || len(b.Available) != 0 || len(b.ComponentVersions) != 0 {
		t.Fatal(b, err)
	}
	b.ConfigMutationTimeoutMS = 190000
	if err = r.SetCapabilities(b); err == nil {
		t.Fatal("read-only cache advertised activation")
	}
}
