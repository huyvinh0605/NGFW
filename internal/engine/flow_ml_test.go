package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/flow"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/eve"
	"github.com/kltngfw/ngfw/internal/inspection/sensor"
	"github.com/kltngfw/ngfw/internal/session"
)

type countingExecutor struct{ calls int }

func (c *countingExecutor) ExecuteInspectionIntent(context.Context, domain.InspectionIntent) (domain.EnforcementResult, error) {
	c.calls++
	return domain.EnforcementResult{}, nil
}

func mlLine(emitted time.Time, source string) string {
	return fmt.Sprintf(`{"timestamp":%q,"event_type":"ml","src_ip":%q,"src_port":40001,"dest_ip":"10.0.0.5","dest_port":1000,"proto":"TCP","ml":{"class":"MALICIOUS","confidence":0.97,"model_version":"flow-behaviour-v1","window_start":%q,"emitted_at":%q,"flows":60,"dest_ips":1,"dest_ports":60,"suricata_alerted":false}}`+"\n",
		emitted.Add(-3*time.Minute).Format("2006-01-02T15:04:05.000000-0700"), source, emitted.Add(-3*time.Minute).Truncate(time.Minute).Format(time.RFC3339), emitted.Format(time.RFC3339Nano))
}

// Worker file -> reader -> runtime -> security event store, with no enforcement.
func TestFlowMLFileBecomesAlertOnlySecurityEvent(t *testing.T) {
	path := os.Getenv("NGFW_TEST_ML_EVENTS") // a file written by ml/flow/worker.py; optional
	want := "10.0.1.9"
	now := time.Now().UTC()
	if path == "" {
		path = filepath.Join(t.TempDir(), "events.json")
		data := mlLine(now, want) + mlLine(now.Add(-time.Hour), "10.0.1.8") +
			fmt.Sprintf(`{"timestamp":%q,"event_type":"stats","stats":{"uptime":1}}`+"\n", now.Format(time.RFC3339Nano))
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runtime := NewRuntime(nil, connectivity.Program{Generation: 1}, 1, session.DefaultRuntimeLimits())
	source := sensor.NewFlowMLSource(path, &eve.MemoryCheckpointStore{})
	r := NewInspectionRuntimeWithScope(runtime, domain.InspectionLimits{}, []inspection.EventSource{source}, flow.Scope{})
	executor := &countingExecutor{}
	r.SetExecutor(executor)
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	var page domain.SecurityEventPage
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && len(page.Items) == 0; time.Sleep(20 * time.Millisecond) {
		page = r.SecurityEvents().Query(domain.SecurityQuery{SensorID: "ml"})
	}
	time.Sleep(300 * time.Millisecond) // the stale record must not follow
	page = r.SecurityEvents().Query(domain.SecurityQuery{SensorID: "ml"})
	if len(page.Items) != 1 {
		t.Fatalf("want 1 ML event, got %d", len(page.Items))
	}
	e := page.Items[0]
	if e.Source != "ML" || e.Verdict != domain.VerdictAlert || e.Enforcement.Status != domain.EnforcementNotRequested ||
		e.CorrelationState != domain.CorrelationUncorrelated || e.ML == nil || e.ML.Flows != 60 || e.FlowTuple == nil || e.FlowTuple.SrcIP.String() != want {
		t.Fatalf("unexpected event: %+v", e)
	}
	if executor.calls != 0 || len(r.intentQueue) != 0 {
		t.Fatal("flow ML produced an enforcement intent")
	}
	if os.Getenv("NGFW_TEST_ML_EVENTS") == "" {
		if h := r.Health()["ml"]; h.State != "HEALTHY" || !h.ProcessReachable || h.ReaderStats["ml_stale"] != 1 {
			t.Fatalf("unexpected health: %+v", h)
		}
	}
}

func TestFlowMLRecordOnlyAcceptedFromMLSource(t *testing.T) {
	line := []byte(mlLine(time.Now(), "10.0.1.9"))
	if _, err := eve.ParseLine(line, inspection.SourcePosition{SensorID: "ids"}); err == nil {
		t.Fatal("ml record accepted from the ids sensor")
	}
	if obs, err := eve.ParseLine(line, inspection.SourcePosition{SensorID: eve.FlowMLSensorID}); err != nil || obs.ML == nil {
		t.Fatalf("ml record rejected: %v", err)
	}
}

func TestFlowMLState(t *testing.T) {
	c := domain.Config{}
	if got := flowMLState(c); got != "OFF" {
		t.Fatal(got)
	}
	c.Protection = &domain.ProtectionConfig{SchemaVersion: 1, FlowML: &domain.FlowMLRuntimeConfig{Enabled: true}}
	if got := flowMLState(c); got != "INSPECTION_REQUIRED" {
		t.Fatal(got)
	}
}
