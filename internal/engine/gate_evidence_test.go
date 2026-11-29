package engine

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestM4EvidencePreservesRealConnectionAndClonesSnapshot(t *testing.T) {
	service := gateTestService(t, gateTestConfig())
	open := gateTestOpen(true)
	open.OriginalPort = 443
	open.TLS = domain.TLSContext{SNI: "lab.example", Available: true}
	connection, err := service.OpenConnection(context.Background(), open)
	if err != nil {
		t.Fatal(err)
	}
	input := gateRequestInput(open, connection)
	input.Context.Scheme = "https"
	input.Inspection.Alerts = []domain.RequestAlert{{Detector: "suricata", SignatureID: "9904001", Action: "allowed", Severity: "3"}}
	decision, err := service.EvaluateRequest(context.Background(), input)
	if err != nil || decision.Verdict != domain.RequestBlock {
		t.Fatalf("request: %+v %v", decision, err)
	}
	item := service.ListRequestGateEvidence(0, 1).Items[0]
	if item.Connection == nil || item.Connection.SourceIP != open.SourceIP || item.Connection.SourcePort != open.SourcePort ||
		item.Connection.DestinationIP != open.OriginalIP || item.Connection.DestinationPort != 443 || item.Connection.TLSAction != domain.TLSGateDecrypt {
		t.Fatalf("missing authoritative connection: %+v", item.Connection)
	}
	// Neither retiring the connection identity nor editing a management reply
	// can erase or change the independently retained alert tuple.
	service.gateMu.Lock()
	delete(service.gateConnections, open.ConnectionID)
	service.gateMu.Unlock()
	item.Connection.SourceIP = "synthetic-worker-ip"
	again := service.ListRequestGateEvidence(0, 1).Items[0]
	if again.Connection.SourceIP != open.SourceIP || again.Inspection.Alerts[0].Severity != "3" {
		t.Fatalf("snapshot aliased state or rewrote sensor priority: %+v", again)
	}
	if again.ExpiresAt.Sub(again.ObservedAt) != 24*time.Hour {
		t.Fatalf("alert retention: %v", again.ExpiresAt.Sub(again.ObservedAt))
	}
}

func TestM4EvidenceRoutineTrafficDoesNotDisplaceAlertAndRemainsBounded(t *testing.T) {
	service := gateTestService(t, gateTestConfig())
	service.MaxDecisions = 2
	put := func(id int, alert bool) {
		requestID := fmt.Sprintf("%032x", id)
		inspection := domain.RequestInspectionResult{Completed: true}
		if alert {
			inspection.Alerts = []domain.RequestAlert{{Detector: "suricata", SignatureID: "9904001"}}
		}
		service.storeGateDecision(domain.RequestContext{RequestID: requestID}, inspection, domain.RequestDecision{DecisionID: requestID})
	}
	put(1, true)
	for i := 2; i <= 100; i++ {
		put(i, false)
	}
	page := service.ListRequestGateEvidence(0, 128)
	if len(page.Items) != 2 || len(page.Items[0].Inspection.Alerts) != 1 || page.Items[1].ExpiresAt.Sub(page.Items[1].ObservedAt) != 10*time.Minute {
		t.Fatalf("routine flood displaced alert or changed normal TTL: %+v", page)
	}
	if service.gateDecisionOrder.Len() != 2 || service.gateOrdinaryOrder.Len() != 1 || service.gateDecisionBytes > defaultEvidenceBytes {
		t.Fatal("evidence queues escaped record/byte bounds")
	}
	// Expiry removes both queue nodes and accounted bytes, including alerts.
	service.gateMu.Lock()
	for id, record := range service.gateDecisions {
		record.expires = time.Now().Add(-time.Second)
		service.gateDecisions[id] = record
	}
	service.gateMu.Unlock()
	if len(service.ListRequestGateEvidence(0, 128).Items) != 0 || service.gateDecisionBytes != 0 || service.gateDecisionOrder.Len() != 0 || service.gateOrdinaryOrder.Len() != 0 {
		t.Fatal("expired evidence retained queue nodes or bytes")
	}
	put(101, true)
	put(102, true)
	put(103, true)
	if got := service.ListRequestGateEvidence(0, 128); len(got.Items) != 2 || got.Items[0].Context.RequestID != fmt.Sprintf("%032x", 102) {
		t.Fatalf("alert-only traffic escaped FIFO count cap: %+v", got)
	}
}

func TestM4EvidenceNeverInventsTupleForUnknownConnection(t *testing.T) {
	service := gateTestService(t, gateTestConfig())
	service.storeGateDecision(domain.RequestContext{RequestID: "unknown"}, domain.RequestInspectionResult{}, domain.RequestDecision{})
	item := service.ListRequestGateEvidence(0, 1).Items[0]
	if item.Connection != nil || item.ExpiresAt.Sub(item.ObservedAt) != 10*time.Minute {
		t.Fatalf("unknown connection invented identity or long retention: %+v", item)
	}
}

func TestM4ForwardAnnotationEvictsRoutineEvidenceBeforeAlert(t *testing.T) {
	service, result := resultFixture(t)
	put := func(id string, alerts []domain.RequestAlert) {
		service.storeGateDecision(domain.RequestContext{RequestID: id}, domain.RequestInspectionResult{Completed: true, Alerts: alerts}, domain.RequestDecision{DecisionID: id})
	}
	put("alert", []domain.RequestAlert{{SignatureID: "9904001"}})
	put("routine", nil)
	service.MaxEvidenceBytes = service.gateDecisionBytes
	if _, err := service.ReportRequestResult(context.Background(), result); err != nil {
		t.Fatal(err)
	}
	if _, ok := service.gateDecisions["routine"]; ok {
		t.Fatal("annotation retained routine evidence instead of alert")
	}
	if _, ok := service.gateDecisions["alert"]; !ok {
		t.Fatal("annotation evicted alert before available routine evidence")
	}
	if service.gateDecisionBytes > service.MaxEvidenceBytes || service.gateOrdinaryOrder.Len() != 1 || service.gateDecisionOrder.Len() != 2 {
		t.Fatal("annotation corrupted evidence bounds or queues")
	}
}

func TestM4EvidenceExpiryPassesLiveAlertToReclaimExpiredRoutine(t *testing.T) {
	service, result := resultFixture(t)
	service.storeGateDecision(domain.RequestContext{RequestID: "alert"}, domain.RequestInspectionResult{Completed: true, Alerts: []domain.RequestAlert{{SignatureID: "9904001"}}}, domain.RequestDecision{})
	service.storeGateDecision(domain.RequestContext{RequestID: "routine"}, domain.RequestInspectionResult{Completed: true}, domain.RequestDecision{})
	if _, err := service.ReportRequestResult(context.Background(), result); err != nil {
		t.Fatal(err)
	}
	service.gateMu.Lock()
	defer service.gateMu.Unlock()
	service.expireGateDecisionsLocked(time.Now().Add(11 * time.Minute))
	if len(service.gateDecisions) != 1 || service.gateDecisionOrder.Len() != 1 || service.gateOrdinaryOrder.Len() != 0 {
		t.Fatalf("live alert prevented routine expiry: %d", len(service.gateDecisions))
	}
	service.expireGateDecisionsLocked(time.Now().Add(25 * time.Hour))
	if len(service.gateDecisions) != 0 || service.gateDecisionBytes != 0 || service.gateDecisionOrder.Len() != 0 {
		t.Fatal("alert did not expire with accounted bytes")
	}
}
