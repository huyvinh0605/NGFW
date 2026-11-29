package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	"github.com/kltngfw/ngfw/internal/session"
)

func TestDeleteSessionAcknowledgesKernelDeletionAndRemovesActiveRow(t *testing.T) {
	source := conntrack.NewFakeSource(4)
	tuple := domain.Tuple{Family: domain.FamilyIPv4, Protocol: 6, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 47000, DstIP: netip.MustParseAddr("10.20.0.10"), DstPort: 18200}
	record := conntrack.Record{Identity: domain.ConntrackIdentity{BootID: "test", Family: domain.FamilyIPv4, ID: 123, Original: tuple}, OriginalTuple: tuple, TCPState: "ESTABLISHED", Presence: conntrack.Presence{OriginalTuple: true, ID: true}}
	source.SetSnapshot(record)
	p, err := connectivity.Compile(config.Defaults(), 1)
	if err != nil {
		t.Fatal(err)
	}
	runtime := engine.NewRuntime(source, p, 1, session.RuntimeLimits{MaxSessions: 4})
	value, _, err := runtime.Store.Apply(record, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	manager, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	api := NewRuntimeAPI(&engine.RuntimeServiceAdapter{Runtime: runtime}, manager, "termination-test-token", nil)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/"+value.SessionID, nil)
	request.Header.Set("Authorization", "Bearer termination-test-token")
	api.Handler().ServeHTTP(response, request)
	var body struct {
		Success bool `json:"success"`
		Data    struct {
			ID         string `json:"session_id"`
			Terminated bool   `json:"terminated"`
			Deleted    bool   `json:"conntrack_deleted"`
			Reset      bool   `json:"tcp_reset_sent"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != 200 || !body.Success || body.Data.ID != value.SessionID || !body.Data.Terminated || !body.Data.Deleted || body.Data.Reset {
		t.Fatalf("incorrect termination receipt: %d %s", response.Code, response.Body)
	}
	if _, err := source.Get(context.Background(), conntrack.Identity(record.Identity)); !errors.Is(err, conntrack.ErrFlowNotFound) {
		t.Fatalf("HTTP success without kernel deletion: %v", err)
	}
	if _, ok := runtime.Store.Get(value.SessionID); ok {
		t.Fatal("HTTP success left active session visible")
	}
}
