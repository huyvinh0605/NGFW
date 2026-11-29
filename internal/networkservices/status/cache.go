// Package status serves immutable, bounded M5 observations. It has no vendor,
// runner, timer, session-store, event-buffer or activation dependency.
package status

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const (
	MaxItems         = 4096
	MaxSnapshotBytes = 2 << 20
	MaxRowBytes      = 8 << 10
	MaxPinned        = 4
	MaxCursors       = 512
	CursorTTL        = 30 * time.Second
	Freshness        = 10 * time.Second
	HAFreshness      = 5 * time.Second
	maxViews         = 112 // Core views plus three RIB views for each of 32 peers.
)

// View is an already collected, typed view. PeerID is mandatory only for peer
// RIB views; producers may never substitute another peer's data. Truncated is
// source truncation, distinct from ordinary pagination.
type View struct {
	Subsystem string                     `json:"subsystem"`
	Name      string                     `json:"name"`
	PeerID    string                     `json:"peer_id,omitempty"`
	Status    domain.SubsystemStatus     `json:"status"`
	Items     []domain.NetworkStatusItem `json:"items"`
	Truncated bool                       `json:"truncated"`
}

type Snapshot struct {
	Generation uint64    `json:"generation"`
	ObservedAt time.Time `json:"observed_at"`
	Views      []View    `json:"views"`
}

type cached struct {
	Snapshot
	id        string
	published int64
}

type pinned struct {
	data    *cached
	expires int64
	epoch   uint64
}

type Cache struct {
	mu         sync.Mutex
	clock      ns.Clock
	generation uint64
	serial     uint64
	pinEpoch   uint64
	latest     *cached
	pins       map[string]pinned
	issued     map[string]string
}

// New has no IO or background work. Its clock must provide monotonic boottime.
func New(clock ns.Clock) (*Cache, error) {
	if clock == nil {
		return nil, domain.ErrNetworkStatusUnavailable
	}
	return &Cache{clock: clock, pins: map[string]pinned{}, issued: map[string]string{}}, nil
}

// Invalidate is called before a generation transition. Old cursors and old
// observations become unavailable even if no new worker snapshot is ready yet.
func (c *Cache) Invalidate(generation uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation == 0 || generation < c.generation {
		return domain.ErrNetworkStatusQuery
	}
	c.generation = generation
	c.latest = nil
	c.pins = map[string]pinned{}
	c.issued = map[string]string{}
	return nil
}

func viewKey(subsystem, view, peer string) string { return subsystem + "/" + view + "/" + peer }

// Publish replaces the entire observation atomically. It rejects oversized or
// inconsistent input instead of silently losing records. Input is detached;
// later producer or reader mutations cannot modify retained observations.
func (c *Cache) Publish(s Snapshot) error {
	now := c.clock.Now()
	if s.Generation == 0 || s.ObservedAt.IsZero() || s.ObservedAt.After(now) || len(s.Views) > maxViews {
		return domain.ErrNetworkStatusQuery
	}
	seen, total, bytes := map[string]bool{}, 0, 0
	for _, v := range s.Views {
		q, err := domain.NormalizeNetworkStatusQuery(domain.NetworkStatusQuery{Subsystem: v.Subsystem, View: v.Name, Filter: v.PeerID})
		key := viewKey(v.Subsystem, v.Name, v.PeerID)
		if err != nil || q.View != v.Name || (!domain.NetworkStatusPeerView(v.Name) && v.PeerID != "") || seen[key] || len(v.Status.ReasonCode) > 128 {
			return domain.ErrNetworkStatusQuery
		}
		seen[key] = true
		switch v.Status.State {
		case "DISABLED", "STARTING", "READY", "DEGRADED", "RECOVERY_REQUIRED", "UNKNOWN":
		default:
			return domain.ErrNetworkStatusQuery
		}
		total += len(v.Items)
		if total > MaxItems {
			return domain.ErrNetworkStatusCapacity
		}
		ids := map[string]bool{}
		for _, item := range v.Items {
			r := item.Record()
			if r == nil || item.Kind != domain.NetworkStatusViewKind(v.Name) || r.Generation != s.Generation || r.ID == "" || len(r.ID) > 192 || ids[r.ID] || r.ObservedAt.IsZero() || r.ObservedAt.After(s.ObservedAt) {
				return domain.ErrNetworkStatusQuery
			}
			ids[r.ID] = true
			if domain.NetworkStatusPeerView(v.Name) {
				source := map[string]string{"bgp-accepted": "BGP_ACCEPTED", "bgp-advertised": "BGP_ADVERTISED", "bgp-received": "BGP_RECEIVED"}[v.Name]
				if item.Route.Source != source {
					return domain.ErrNetworkStatusQuery
				}
			}
			raw, err := json.Marshal(item)
			if err != nil || len(raw) > MaxRowBytes {
				return domain.ErrNetworkStatusCapacity
			}
			bytes += len(raw)
			if bytes > MaxSnapshotBytes {
				return domain.ErrNetworkStatusCapacity
			}
		}
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > MaxSnapshotBytes {
		return domain.ErrNetworkStatusCapacity
	}
	var detached Snapshot
	if err = json.Unmarshal(raw, &detached); err != nil {
		return domain.ErrNetworkStatusQuery
	}
	for i := range detached.Views {
		sort.Slice(detached.Views[i].Items, func(a, b int) bool {
			return detached.Views[i].Items[a].Record().ID < detached.Views[i].Items[b].Record().ID
		})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stamp := c.clock.BoottimeNS()
	if stamp < 0 || s.Generation < c.generation || (c.latest != nil && s.Generation == c.generation && s.ObservedAt.Before(c.latest.ObservedAt)) {
		return domain.ErrNetworkStatusQuery
	}
	if s.Generation != c.generation {
		c.pins = map[string]pinned{}
		c.issued = map[string]string{}
	}
	c.generation = s.Generation
	c.serial++
	hash := sha256.New()
	_, _ = hash.Write(raw)
	_, _ = fmt.Fprintf(hash, "/%d/%d/%d", c.serial, stamp, now.UnixNano())
	c.latest = &cached{Snapshot: detached, id: hex.EncodeToString(hash.Sum(nil)), published: stamp}
	c.prune(stamp)
	return nil
}

func (c *Cache) prune(now int64) {
	for id, p := range c.pins {
		if now < p.data.published || now >= p.expires {
			delete(c.pins, id)
		}
	}
	for token, snapshot := range c.issued {
		if _, ok := c.pins[snapshot]; !ok {
			delete(c.issued, token)
		}
	}
}

type cursor struct {
	Snapshot string `json:"s"`
	Query    string `json:"q"`
	Offset   int    `json:"o"`
	Epoch    uint64 `json:"e"`
}

func queryHash(q domain.NetworkStatusQuery) string {
	h := sha256.Sum256([]byte(viewKey(q.Subsystem, q.View, q.Filter)))
	return hex.EncodeToString(h[:])
}

func matches(item domain.NetworkStatusItem, q domain.NetworkStatusQuery) bool {
	if q.Filter == "" || domain.NetworkStatusPeerView(q.View) {
		return true
	}
	if q.View == "routes" {
		return item.Route.Prefix == q.Filter
	}
	id := item.Record().ID
	return id == q.Filter || strings.HasPrefix(id, q.Filter+"/")
}

// Status serves memory only; it never starts an observer or refreshes a daemon.
// Four immutable snapshots can be pinned for 30s. Capacity is explicit instead
// of silently evicting another administrator's valid continuation.
func (c *Cache) Status(ctx context.Context, query domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	q, err := domain.NormalizeNetworkStatusQuery(query)
	if err != nil {
		return domain.NetworkStatusPage{}, err
	}
	if err = ctx.Err(); err != nil {
		return domain.NetworkStatusPage{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.BoottimeNS()
	if now < 0 {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	c.prune(now)
	data, offset := c.latest, 0
	if q.Cursor != "" {
		raw, e := base64.RawURLEncoding.DecodeString(q.Cursor)
		var token cursor
		if e != nil || json.Unmarshal(raw, &token) != nil || token.Query != queryHash(q) || token.Offset < 1 {
			return domain.NetworkStatusPage{}, domain.ErrNetworkStatusQuery
		}
		p, ok := c.pins[token.Snapshot]
		if !ok || p.data.Generation != c.generation || p.epoch != token.Epoch {
			return domain.NetworkStatusPage{}, domain.ErrNetworkCursorExpired
		}
		// Only continuations actually issued by this cache are valid. A public
		// query hash alone would allow a caller to rewrite a token's filter/offset.
		if c.issued[q.Cursor] != token.Snapshot {
			return domain.NetworkStatusPage{}, domain.ErrNetworkStatusQuery
		}
		data, offset = p.data, token.Offset
	}
	if data == nil {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	peer := ""
	if domain.NetworkStatusPeerView(q.View) {
		peer = q.Filter
	}
	var v *View
	for i := range data.Views {
		candidate := &data.Views[i]
		if viewKey(candidate.Subsystem, candidate.Name, candidate.PeerID) == viewKey(q.Subsystem, q.View, peer) {
			v = candidate
			break
		}
	}
	if v == nil {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	page := domain.NetworkStatusPage{Schema: domain.NetworkServicesSchema, Subsystem: q.Subsystem, Status: v.Status, Generation: data.Generation, SnapshotID: data.id, SnapshotTime: data.ObservedAt, Items: []domain.NetworkStatusItem{}, Truncated: v.Truncated}
	matched := 0
	for _, item := range v.Items {
		if !matches(item, q) {
			continue
		}
		if matched >= offset && len(page.Items) < q.Limit {
			page.Items = append(page.Items, item)
		}
		matched++
	}
	if offset > matched {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusQuery
	}
	page.HasMore = offset+len(page.Items) < matched
	if page.HasMore {
		pin, exists := c.pins[data.id]
		if !exists {
			if len(c.pins) >= MaxPinned {
				return domain.NetworkStatusPage{}, domain.ErrNetworkStatusCapacity
			}
			c.pinEpoch++
			pin = pinned{data: data, expires: now + int64(CursorTTL), epoch: c.pinEpoch}
		}
		raw, _ := json.Marshal(cursor{Snapshot: data.id, Query: queryHash(q), Offset: offset + len(page.Items), Epoch: pin.epoch})
		next := base64.RawURLEncoding.EncodeToString(raw)
		if c.issued[next] == "" && len(c.issued) >= MaxCursors {
			return domain.NetworkStatusPage{}, domain.ErrNetworkStatusCapacity
		}
		if !exists {
			c.pins[data.id] = pin
		}
		c.issued[next] = data.id
		page.NextCursor = next
	}
	// The result owns its nested slices/pointers; the stored snapshot is immutable.
	raw, err := json.Marshal(page)
	if err != nil {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	var detached domain.NetworkStatusPage
	if err = json.Unmarshal(raw, &detached); err != nil {
		return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
	}
	page = detached
	freshness := Freshness
	if q.Subsystem == "ha" {
		freshness = HAFreshness
	}
	wallNow := c.clock.Now()
	rowStale := func(r *domain.NetworkStatusRecord) bool {
		return r.Stale || wallNow.Before(r.ObservedAt) || wallNow.Sub(r.ObservedAt) >= freshness
	}
	stale := now < data.published || now-data.published >= int64(freshness) || wallNow.Before(data.ObservedAt) || wallNow.Sub(data.ObservedAt) >= freshness
	// A freshly published aggregate must not reset the age of its individual
	// source observations (in particular Keepalived's five-second proof).
	for _, item := range v.Items {
		if rowStale(item.Record()) {
			stale = true
			break
		}
	}
	if stale && page.Status.State != "DISABLED" {
		page.Status.Reachable, page.Status.Applied, page.Status.Operational = false, false, false
		if page.Status.State != "RECOVERY_REQUIRED" {
			page.Status.State, page.Status.ReasonCode = "UNKNOWN", "M5_STATUS_STALE"
		}
	}
	for _, item := range page.Items {
		r := item.Record()
		if rowStale(r) || stale {
			r.Stale, r.Reason = true, "M5_STATUS_STALE"
			if item.VRRPGroup != nil {
				item.VRRPGroup.State, item.VRRPGroup.VIPPresent = "UNKNOWN", false
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return domain.NetworkStatusPage{}, err
	}
	return page, nil
}
