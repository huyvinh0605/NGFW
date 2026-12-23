// Package runtimemetrics publishes opt-in, private process snapshots for soak
// acceptance. It has no listener, request labels or request content.
package runtimemetrics

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/metrics"
	"time"
)

type Snapshot struct {
	SchemaVersion int       `json:"schema_version"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"exporter_started_at"`
	ObservedAt    time.Time `json:"observed_at"`
	UptimeNS      int64     `json:"exporter_uptime_ns"`
	Goroutines    uint64    `json:"go_goroutines"`
	HeapLive      uint64    `json:"go_heap_live_bytes"`
	HeapObjects   uint64    `json:"go_heap_objects_bytes"`
	MemoryTotal   uint64    `json:"go_memory_total_bytes"`
}

// Start is disabled when path is empty. Otherwise its parent must already
// exist and be writable by the service UID. stop cancels and joins the writer.
func Start(parent context.Context, path string, onError func(error)) (stop func(), err error) {
	if path == "" {
		return func() {}, nil
	}
	if parent == nil || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("runtime metrics require a context and absolute path")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("runtime metrics target must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	started := time.Now()
	if err := write(path, started); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		failed := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				err := write(path, started)
				if err != nil && !failed && onError != nil {
					onError(err)
				}
				failed = err != nil
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

func write(path string, started time.Time) error {
	samples := []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples)
	for _, sample := range samples {
		if sample.Value.Kind() != metrics.KindUint64 {
			return fmt.Errorf("runtime metric unavailable: %s", sample.Name)
		}
	}
	now := time.Now()
	value := Snapshot{SchemaVersion: 1, PID: os.Getpid(), StartedAt: started.UTC(), ObservedAt: now.UTC(),
		UptimeNS: now.Sub(started).Nanoseconds(), Goroutines: samples[0].Value.Uint64(),
		HeapLive: samples[1].Value.Uint64(), HeapObjects: samples[2].Value.Uint64(), MemoryTotal: samples[3].Value.Uint64()}
	file, err := os.CreateTemp(filepath.Dir(path), ".runtime-metrics-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	encodeErr := json.NewEncoder(file).Encode(value)
	closeErr := file.Close()
	if encodeErr != nil {
		return encodeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(name, path)
}
