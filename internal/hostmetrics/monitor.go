package hostmetrics

import (
	"context"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"net"
	"sync"
	"time"
)

type Resource struct {
	Percent float64 `json:"percent"`
	Used    uint64  `json:"used_bytes"`
	Total   uint64  `json:"total_bytes"`
}
type Interface struct {
	Name   string   `json:"name"`
	Index  int      `json:"index"`
	RX     uint64   `json:"rx_bytes"`
	TX     uint64   `json:"tx_bytes"`
	RXMbps *float64 `json:"rx_mbps"`
	TXMbps *float64 `json:"tx_mbps"`
}
type Snapshot struct {
	SampledAt  time.Time         `json:"sampled_at"`
	CPU        *float64          `json:"cpu_percent"`
	Memory     *Resource         `json:"memory"`
	Disk       *Resource         `json:"disk"`
	Uptime     *uint64           `json:"uptime_seconds"`
	Interfaces []Interface       `json:"interfaces"`
	Errors     map[string]string `json:"errors"`
}
type Monitor struct {
	mu    sync.RWMutex
	value Snapshot
}

func (m *Monitor) Snapshot() Snapshot { m.mu.RLock(); defer m.mu.RUnlock(); return m.value }

func Rate(before, after uint64, elapsed time.Duration) *float64 {
	if after < before || elapsed <= 0 || elapsed > 10*time.Second {
		return nil
	}
	v := float64(after-before) * 8 / elapsed.Seconds() / 1e6
	return &v
}
func Start(ctx context.Context) *Monitor {
	m := &Monitor{value: Snapshot{Errors: map[string]string{"collector": "warming up"}}}
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var previous map[string]Interface
		var previousAt time.Time
		for {
			if ctx.Err() != nil {
				return
			}
			sampleCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			s := Snapshot{Errors: map[string]string{}, Interfaces: []Interface{}}
			if v, e := cpu.PercentWithContext(sampleCtx, time.Second, false); e == nil && len(v) == 1 {
				s.CPU = &v[0]
			} else {
				s.Errors["cpu"] = "CPU sample unavailable"
			}
			if v, e := mem.VirtualMemoryWithContext(sampleCtx); e == nil && v.Total > 0 && v.Available <= v.Total {
				used := v.Total - v.Available
				s.Memory = &Resource{100 * float64(used) / float64(v.Total), used, v.Total}
			} else {
				s.Errors["memory"] = "memory sample unavailable"
			}
			if v, e := disk.UsageWithContext(sampleCtx, "/"); e == nil {
				s.Disk = &Resource{v.UsedPercent, v.Used, v.Total}
			} else {
				s.Errors["disk"] = "root filesystem sample unavailable"
			}
			if v, e := host.UptimeWithContext(sampleCtx); e == nil {
				s.Uptime = &v
			} else {
				s.Errors["uptime"] = "uptime unavailable"
			}
			counters, err := gnet.IOCountersWithContext(sampleCtx, true)
			now := time.Now()
			s.SampledAt = now.UTC()
			current := map[string]Interface{}
			if err != nil {
				s.Errors["interfaces"] = "interface counters unavailable"
			} else {
				for _, v := range counters {
					iface, e := net.InterfaceByName(v.Name)
					if e != nil {
						continue
					}
					item := Interface{Name: v.Name, Index: iface.Index, RX: v.BytesRecv, TX: v.BytesSent}
					if old, ok := previous[v.Name]; ok && old.Index == item.Index {
						item.RXMbps = Rate(old.RX, item.RX, now.Sub(previousAt))
						item.TXMbps = Rate(old.TX, item.TX, now.Sub(previousAt))
					}
					current[v.Name] = item
					s.Interfaces = append(s.Interfaces, item)
				}
			}
			cancel()
			previous = current
			previousAt = now
			m.mu.Lock()
			m.value = s
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return m
}
