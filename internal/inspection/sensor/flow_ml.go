package sensor

import (
	"context"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/eve"
)

const (
	flowMLHeartbeatTimeout = 60 * time.Second
	// Results written while flow ML was switched off, or during a long engine
	// outage, are history and must not surface as new alerts.
	flowMLMaxAge = 10 * time.Minute
)

// FlowMLSource reads the alert file of ml/flow/worker.py. It forwards only "ml"
// records and uses the worker's periodic stats record as its heartbeat.
type FlowMLSource struct {
	reader  *eve.Reader
	mu      sync.Mutex
	started time.Time
	beat    time.Time
	stale   uint64
}

func NewFlowMLSource(path string, checkpoint eve.CheckpointStore) *FlowMLSource {
	position := inspection.SourcePosition{SensorID: eve.FlowMLSensorID, SensorEpoch: "flow-ml", Mode: domain.InspectionModeIDS}
	return &FlowMLSource{reader: eve.NewReader(path, position, checkpoint), started: time.Now()}
}

type flowMLSink struct {
	owner *FlowMLSource
	next  inspection.ObservationSink
}

func (s flowMLSink) TrySubmit(obs inspection.Observation) bool {
	now := time.Now()
	if obs.Stats != nil && obs.ObservedAt != nil {
		s.owner.mu.Lock()
		s.owner.beat = *obs.ObservedAt
		s.owner.mu.Unlock()
	}
	if obs.ML == nil {
		return true
	}
	if now.Sub(obs.ML.EmittedAt) > flowMLMaxAge {
		s.owner.mu.Lock()
		s.owner.stale++
		s.owner.mu.Unlock()
		return true
	}
	return s.next.TrySubmit(obs)
}

func (s *FlowMLSource) Run(ctx context.Context, sink inspection.ObservationSink) error {
	return s.reader.Run(ctx, flowMLSink{owner: s, next: sink})
}

func (s *FlowMLSource) Snapshot() inspection.SourceHealth { return s.snapshotAt(time.Now()) }

func (s *FlowMLSource) snapshotAt(now time.Time) inspection.SourceHealth {
	result := s.reader.Snapshot()
	s.mu.Lock()
	beat, started, stale := s.beat, s.started, s.stale
	s.mu.Unlock()
	result.ReaderStats["ml_stale"] = stale
	if !beat.IsZero() {
		result.LastHeartbeat = &beat
	}
	switch {
	case !beat.IsZero() && now.Sub(beat) <= flowMLHeartbeatTimeout:
		result.ProcessReachable = true
	case beat.IsZero() && now.Sub(started) <= flowMLHeartbeatTimeout:
		result.State, result.Reason = "STARTING", "waiting for the flow ML worker heartbeat"
	default:
		result.State, result.Reason = "UNAVAILABLE", "flow ML worker heartbeat missing; check ngfw-flow-ml.service"
	}
	return result
}
