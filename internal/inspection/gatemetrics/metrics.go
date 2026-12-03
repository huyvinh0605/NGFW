// Package gatemetrics records bounded, opt-in request-gate stage histograms.
// It never stores request identities or application data.
package gatemetrics

import (
	"context"
	"encoding/json"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"
)

type Stage int

const (
	Admission Stage = iota
	ReadBody
	Normalize
	Decode
	BuildPCAP
	QueueWait
	JobIO
	Submit
	SensorWait
	ReadEVE
	ValidateEVE
	Engine
	HeldRequest
	UpstreamFirstByte
	Forward
	TLSDownstream
	TLSUpstream
	DialUpstream
	BuilderWait
	stageCount
)

var stageNames = [...]string{"admission", "read_body", "normalize", "decode", "pcap_build", "queue_wait", "job_io", "submit_ack", "sensor_wait", "eve_read", "eve_validate", "engine", "held_request", "upstream_first_byte", "forward", "tls_downstream", "tls_upstream", "dial_upstream", "builder_wait"}

type histogram struct {
	count   atomic.Uint64
	sum     atomic.Uint64
	max     atomic.Uint64
	buckets [32]atomic.Uint64
}

var enabled atomic.Bool
var histograms [stageCount]histogram
var controlRPC atomic.Uint64

func ControlCommand() {
	if enabled.Load() {
		controlRPC.Add(1)
	}
}

func Start() time.Time {
	if !enabled.Load() {
		return time.Time{}
	}
	return time.Now()
}

func Finish(stage Stage, start time.Time) {
	if start.IsZero() {
		return
	}
	Observe(stage, time.Since(start))
}

func Observe(stage Stage, duration time.Duration) {
	if !enabled.Load() || stage < 0 || stage >= stageCount {
		return
	}
	ns := uint64(max(duration, 0))
	h := &histograms[stage]
	h.count.Add(1)
	h.sum.Add(ns)
	for previous := h.max.Load(); ns > previous; previous = h.max.Load() {
		if h.max.CompareAndSwap(previous, ns) {
			break
		}
	}
	index := min(bits.Len64(ns/1000), 31)
	h.buckets[index].Add(1)
}

type Histogram struct {
	Count   uint64     `json:"count"`
	SumNS   uint64     `json:"sum_ns"`
	MaxNS   uint64     `json:"max_ns"`
	Buckets [32]uint64 `json:"buckets"`
}

func Snapshot() map[string]Histogram {
	result := make(map[string]Histogram, stageCount)
	for i := Stage(0); i < stageCount; i++ {
		h := &histograms[i]
		s := Histogram{Count: h.count.Load(), SumNS: h.sum.Load(), MaxNS: h.max.Load()}
		for j := range s.Buckets {
			s.Buckets[j] = h.buckets[j].Load()
		}
		result[stageNames[i]] = s
	}
	return result
}

// Export enables recording and atomically publishes a private snapshot once
// per second. Bucket i covers floor(duration_us) < 2^i, with bucket 31 open.
// The path is a local deployment setting, never request-controlled.
func Export(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return os.ErrInvalid
	}
	enabled.Store(true)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		write := func() {
			var memory runtime.MemStats
			runtime.ReadMemStats(&memory)
			data, err := json.Marshal(struct {
				ObservedAt time.Time            `json:"observed_at"`
				Stages     map[string]Histogram `json:"stages"`
				ControlRPC uint64               `json:"control_rpc"`
				Goroutines int                  `json:"go_goroutines"`
				HeapAlloc  uint64               `json:"go_heap_alloc_bytes"`
				HeapSys    uint64               `json:"go_heap_sys_bytes"`
			}{time.Now().UTC(), Snapshot(), controlRPC.Load(), runtime.NumGoroutine(), memory.HeapAlloc, memory.HeapSys})
			if err != nil {
				return
			}
			file, err := os.CreateTemp(filepath.Dir(path), ".gate-metrics-")
			if err != nil {
				return
			}
			name := file.Name()
			_, err = file.Write(data)
			closeErr := file.Close()
			if err == nil && closeErr == nil {
				_ = os.Rename(name, path)
			}
			_ = os.Remove(name)
		}
		for {
			select {
			case <-ticker.C:
				write()
			case <-ctx.Done():
				write()
				return
			}
		}
	}()
	return nil
}
