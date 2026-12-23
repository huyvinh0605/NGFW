package session

import (
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// Only presentation omits the original source port. NAT, policy decisions,
// expiry, accounting and inspection always operate on the original sessions.
func keyFor(v *activeSession) domain.SessionGroupKey {
	t := v.Identity.Original
	return domain.SessionGroupKey{
		Source: t.SrcIP, Destination: t.DstIP, Port: t.DstPort, Protocol: t.Protocol,
		Direction: v.ConnectionType, From: v.SourceZone, To: v.DestinationZone,
		Namespace: v.Identity.NetworkNS, Zone: v.Identity.Zone,
	}
}

type monitorFilter struct {
	broadcasts   map[netip.Addr]bool
	group        *domain.SessionGroupKey
	defaultScope bool
}

func (m *monitorFilter) matches(v *activeSession) bool {
	if m.defaultScope && v.ConnectionType != "FORWARD" && !(v.ConnectionType == "IN" && v.SourceZone == "mgmt" && v.DestinationZone == "local") {
		return false
	}
	if m.broadcasts[v.Identity.Original.DstIP] {
		return false
	}
	return m.group == nil || keyFor(v) == *m.group
}

func MonitorFilter(f SessionFilter, interfaces []domain.Interface, token string) (SessionFilter, error) {
	m := &monitorFilter{broadcasts: map[netip.Addr]bool{netip.AddrFrom4([4]byte{255, 255, 255, 255}): true}, defaultScope: f.ConnectionType == ""}
	for _, iface := range interfaces {
		for _, cidr := range iface.IPv4Addresses {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || !p.Addr().Is4() || p.Bits() > 30 {
				continue
			}
			a := p.Addr().As4()
			for i := p.Bits(); i < 32; i++ {
				a[i/8] |= 1 << (7 - i%8)
			}
			m.broadcasts[netip.AddrFrom4(a)] = true
		}
	}
	if token != "" {
		key, err := domain.ParseSessionGroup(token)
		if err != nil {
			return f, err
		}
		m.group = &key
	}
	f.ExcludeProxyUpstream = true
	f.monitor = m
	return f, nil
}

// A scratch set per non-singleton group. Dense groups need at most 8 KiB
// for the bitmap, including both endpoints 0 and 65535.
type portSet struct {
	small  []uint16
	bitmap *[1024]uint64
}

func (p *portSet) add(port uint16) {
	if p.bitmap == nil {
		if len(p.small) < 4096 {
			p.small = append(p.small, port)
			return
		}
		p.bitmap = new([1024]uint64)
		for _, v := range p.small {
			p.bitmap[v>>6] |= 1 << (v & 63)
		}
		p.small = nil
	}
	p.bitmap[port>>6] |= 1 << (port & 63)
}
func (p *portSet) count() int {
	if p.bitmap == nil {
		slices.Sort(p.small)
		p.small = slices.Compact(p.small)
		return len(p.small)
	}
	n := 0
	for _, v := range p.bitmap {
		n += bits.OnesCount64(v)
	}
	return n
}

type rollup struct {
	domain.SessionGroup
	ports portSet
}

func (g *rollup) add(v *activeSession) {
	g.Count++
	g.ports.add(v.Identity.Original.SrcPort)
	g.States[v.State]++
	if g.Count == 1 || v.CreatedAt.Before(g.FirstSeen) {
		g.FirstSeen = v.CreatedAt
	}
	if v.LastSeen.After(g.LastSeen) {
		g.LastSeen = v.LastSeen
	}
	for _, field := range v.Quality.MissingFields {
		if field == "counters" || field == "counters_original" || field == "counters_reply" {
			g.Incomplete = true
		}
	}
	g.Bytes += v.BytesOriginal + v.BytesReply
	g.Packets += v.PacketsOriginal + v.PacketsReply
}

type groupRow struct {
	id      string
	created time.Time
	sum     *rollup
}

func orderGroup(a, b groupRow) int {
	if c := a.created.Compare(b.created); c != 0 {
		return c
	}
	return strings.Compare(a.id, b.id)
}

// Keep only one row per key and materialize full sessions for one page.
// Sort outside the owner lock and retry once under lock on membership changes.
func (s *RuntimeStore) QueryGroups(f SessionFilter, page Page) domain.SessionPage {
	if page.Size <= 0 {
		page.Size = 100
	}
	page.Size = min(page.Size, 500)
	page.Number = max(1, page.Number)
	collect := func() ([]groupRow, int) {
		index := make(map[domain.SessionGroupKey]int)
		var rows []groupRow
		total := 0
		for id, v := range s.byID {
			if !matches(v, f) {
				continue
			}
			total++
			row := groupRow{id: id, created: v.CreatedAt}
			if v.Identity.Original.Protocol == 6 || v.Identity.Original.Protocol == 17 {
				key := keyFor(v)
				if pos, ok := index[key]; ok {
					prev := &rows[pos]
					if prev.sum == nil {
						prev.sum = &rollup{SessionGroup: domain.SessionGroup{States: make(map[domain.SessionState]int)}}
						prev.sum.add(s.byID[prev.id])
					}
					prev.sum.add(v)
					if orderGroup(row, *prev) < 0 {
						prev.id, prev.created = id, v.CreatedAt
					}
					continue
				}
				index[key] = len(rows)
			}
			rows = append(rows, row)
		}
		return rows, total
	}
	s.mu.RLock()
	rows, total := collect()
	revision := s.queryRevision
	s.mu.RUnlock()
	slices.SortFunc(rows, orderGroup)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if revision != s.queryRevision {
		rows, total = collect()
		slices.SortFunc(rows, orderGroup)
	}
	start := len(rows)
	if page.Number-1 <= len(rows)/page.Size {
		start = (page.Number - 1) * page.Size
	}
	end := min(start+page.Size, len(rows))
	out := domain.SessionPage{View: "groups", Total: total, GroupTotal: len(rows), Page: page.Number, PageSize: page.Size, HasMore: end < len(rows), StoreRevision: s.revision, SnapshotTime: time.Now().UTC(), Groups: map[string]domain.SessionGroup{}}
	for _, r := range rows[start:end] {
		v := s.byID[r.id]
		out.Items = append(out.Items, materializeSession(v))
		if g := r.sum; g != nil {
			g.ID = keyFor(v).Token()
			g.SourcePorts = g.ports.count()
			out.Groups[r.id] = g.SessionGroup
		}
	}
	return out
}

func (s *RuntimeStore) MonitorCounts(f SessionFilter, generation uint64) domain.SessionPage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := &domain.SessionCounts{}
	for _, v := range s.byID {
		if !matches(v, f) {
			continue
		}
		c.Active++
		if v.EffectiveDecision == domain.DecisionAllow && v.DecisionGeneration == generation && !v.Revoked && v.InvalidatedAt == nil {
			c.Allowed++
		}
	}
	return domain.SessionPage{View: "counts", Counts: c, Generation: generation, Total: int(c.Active), SnapshotTime: time.Now().UTC(), StoreRevision: s.revision}
}
