package management

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	"github.com/kltngfw/ngfw/internal/engineipc"
)

// Advertise the transport capability on a fixture; the real adapter still
// refuses nonnil M5. This proves the wire budget, not M5 dataplane acceptance.
type pairedLegacyFixture struct{ *engine.RuntimeServiceAdapter }

func (pairedLegacyFixture) NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error) {
	return domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}, ConfigMutationTimeoutMS: 190000}, nil
}

func TestM5ConfigWire(t *testing.T) {
	manager, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	var budget atomic.Int64
	var applies atomic.Int32
	adapter := engine.NewRuntimeServiceAdapter(nil, manager, func(ctx context.Context, _ domain.Config) error {
		deadline, _ := ctx.Deadline()
		budget.Store(int64(time.Until(deadline)))
		applies.Add(1)
		timer := time.NewTimer(80 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	socket := t.TempDir() + "/engine.sock"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engineipc.NewRuntimeServer(socket, pairedLegacyFixture{adapter}).Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ready := time.Now().Add(2 * time.Second)
	for {
		conn, e := net.DialTimeout("unix", socket, 10*time.Millisecond)
		if e == nil {
			conn.Close()
			break
		}
		if time.Now().After(ready) {
			t.Fatal(e)
		}
		time.Sleep(time.Millisecond)
	}
	editor, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	a := NewRuntimeAPI(engineipc.NewRuntimeClient(socket), editor, "test-token", nil)
	server := httptest.NewUnstartedServer(a.Handler())
	server.Config.WriteTimeout = 20 * time.Millisecond
	server.Start()
	defer server.Close()
	request, _ := http.NewRequest("POST", server.URL+"/api/v1/policies/commit", strings.NewReader(`{"expected_version":0}`))
	request.Header.Set("Authorization", "Bearer test-token")
	client := server.Client()
	client.Timeout = 3 * time.Second
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("negotiated response was cut off by short default write timeout", err)
	}
	defer response.Body.Close()
	var envelope struct {
		Success bool                 `json:"success"`
		Data    domain.ConfigVersion `json:"data"`
	}
	if err = json.NewDecoder(response.Body).Decode(&envelope); err != nil || response.StatusCode != 200 || !envelope.Success || envelope.Data.Version != 1 {
		t.Fatal(response.StatusCode, envelope, err)
	}
	if applies.Load() != 1 || manager.Version().Version != 1 || editor.Version().Version != 1 {
		t.Fatal("wire/config authority mismatch")
	}
	if got := time.Duration(budget.Load()); got < 189*time.Second || got > 190*time.Second {
		t.Fatal("HTTP lost IPC negotiation", got)
	}
}
