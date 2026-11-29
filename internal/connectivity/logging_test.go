package connectivity

import (
	"encoding/json"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestLoggingFlagsPreserveLegacyProxyMatcherJSON(t *testing.T) {
	// ProxySelectionRule embeds Rule in hash-authenticated activation files.
	// Notification controls must not add fields to that existing wire format.
	p, err := Compile(domain.Config{Policies: []domain.SecurityPolicy{{ID: "web", Name: "web", Priority: 10, SourceZones: []string{"lan"}, DestinationZones: []string{"dmz"}, Action: domain.DecisionAllow, Enabled: true, LogStart: true, LogEnd: true}}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	start, end := p.ConnectionLogging("web")
	if !start || !end {
		t.Fatal("compiled program lost logging flags")
	}
	clone := p.Clone()
	clone.logging["web"] = connectionLogging{}
	if start, end := p.ConnectionLogging("web"); !start || !end {
		t.Fatal("cloning shared mutable logging metadata")
	}
	rule := p.Rules[0]
	encoded, err := json.Marshal(rule)
	const legacy = `{"ID":"web","Name":"web","Priority":10,"SourceZones":{"lan":{}},"DestinationZones":{"dmz":{}},"SourceAddresses":[],"DestinationAddresses":[],"Services":null,"Action":"ALLOW","Enabled":true}`
	if err != nil || string(encoded) != legacy {
		t.Fatalf("persisted matcher format changed: %s %v", encoded, err)
	}
	var restored Rule
	if err := json.Unmarshal([]byte(legacy), &restored); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(restored)
	if err != nil || string(again) != legacy {
		t.Fatalf("legacy matcher changed after loading: %s %v", again, err)
	}
}
