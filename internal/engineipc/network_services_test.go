package engineipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
)

type ipcNetworkClock struct{}

func (ipcNetworkClock) Now() time.Time    { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }
func (ipcNetworkClock) BoottimeNS() int64 { return int64(time.Second) }

type networkRuntimeFake struct {
	fakeRuntimeService
	*status.Runtime
	capCalls atomic.Int32
}

func (s *networkRuntimeFake) NetworkServicesCapabilities(ctx context.Context) (domain.NetworkServicesCapabilities, error) {
	s.capCalls.Add(1)
	return s.Runtime.NetworkServicesCapabilities(ctx)
}
func networkFixture(t *testing.T) *networkRuntimeFake {
	t.Helper()
	clock := ipcNetworkClock{}
	r, err := status.NewRuntime(clock, domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}, Limits: map[string]uint64{"page": 200}})
	if err != nil {
		t.Fatal(err)
	}
	view := status.View{Subsystem: "routing", Name: "routes", Status: domain.SubsystemStatus{State: "READY", Configured: true, Reachable: true, Applied: true, Operational: true}}
	for _, id := range []string{"r1", "r2", "r3"} {
		view.Items = append(view.Items, domain.NetworkStatusItem{Kind: "route", Route: &domain.RouteStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: id, Generation: 7, ObservedAt: clock.Now()}, Prefix: "10.0.0.0/24", Source: "BGP"}})
	}
	if err = r.Cache.Publish(status.Snapshot{Generation: 7, ObservedAt: clock.Now(), Views: []status.View{view}}); err != nil {
		t.Fatal(err)
	}
	return &networkRuntimeFake{Runtime: r}
}

func TestM5IPCReadOnlyPages(t *testing.T) {
	service := networkFixture(t)
	socket, cancel := startRuntimeTestServer(t, service, nil)
	defer cancel()
	client := NewRuntimeClient(socket)
	for i := 0; i < 20; i++ {
		caps, err := client.NetworkServicesCapabilities(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		caps.Supported[0] = "reader mutation"
		caps.Limits["page"] = 999
	}
	if service.capCalls.Load() != 1 {
		t.Fatal("successful capabilities were not cached", service.capCalls.Load())
	}
	q := domain.NetworkStatusQuery{Subsystem: "routing", View: "routes", Limit: 1}
	first, err := client.NetworkServicesStatus(context.Background(), q)
	if err != nil || first.Items[0].Record().ID != "r1" {
		t.Fatal(first, err)
	}
	q.Cursor = first.NextCursor
	second, err := client.NetworkServicesStatus(context.Background(), q)
	if err != nil || second.Items[0].Record().ID != "r2" || second.SnapshotID != first.SnapshotID {
		t.Fatal(second, err)
	}
	if err = service.Cache.Invalidate(8); err != nil {
		t.Fatal(err)
	}
	_, err = client.NetworkServicesStatus(context.Background(), q)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code != "CURSOR_EXPIRED" {
		t.Fatal("lost typed cursor error", err)
	}
	if _, err = client.NetworkServicesCapabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	if service.capCalls.Load() != 2 {
		t.Fatal("IPC failure kept cached capabilities")
	}
	// The read surface cannot open the configuration mutation gate.
	_, err = client.CommitConfig(context.Background(), domain.Config{NetworkServices: &domain.NetworkServicesConfig{Schema: 1}}, 7, "test", "", "same-id")
	if err == nil || !strings.Contains(err.Error(), "M5_CAPABILITY_UNSUPPORTED") {
		t.Fatal("read capability authorized mutation", err)
	}
	if client.MutationTimeout != 60*time.Second {
		t.Fatal("read capability changed legacy timeout")
	}
}

func TestM5IPCOptionalServiceAndQueryBounds(t *testing.T) {
	socket, cancel := startRuntimeTestServer(t, fakeRuntimeService{}, nil)
	defer cancel()
	client := NewRuntimeClient(socket)
	_, err := client.NetworkServicesCapabilities(context.Background())
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code != "M5_CAPABILITY_UNSUPPORTED" {
		t.Fatal(err)
	}
	service := networkFixture(t)
	s := NewRuntimeServer("unused", service)
	for _, raw := range []string{`{"subsystem":"routing","view":"routes","limit":201}`, `{"subsystem":"routing","view":"routes","command":"show running-config"}`, `{"subsystem":"routing","view":"../../secret"}`, `{"subsystem":"routing","view":"bgp-received"}`, `{"subsystem":"routing","view":"routes","limit":1,"limit":2}`, `{"Subsystem":"routing"}`, `{"subsystem":"ha","limit":null}`, `null`} {
		_, err = s.dispatch(context.Background(), runtimeRequest{Operation: "network_services.status", Payload: json.RawMessage(raw)})
		if !errors.Is(err, domain.ErrNetworkStatusQuery) {
			t.Fatal("invalid query accepted", raw, err)
		}
	}
	if service.capCalls.Load() != 0 {
		t.Fatal("status query probed capability")
	}
}

func TestM5IPCBoundsAndCache(t *testing.T) {
	service := networkFixture(t)
	socket, cancel := startRuntimeTestServer(t, service, func(s *RuntimeServer) { s.MaxResponseBytes = 256 })
	defer cancel()
	client := NewRuntimeClient(socket)
	_, err := client.NetworkServicesStatus(context.Background(), domain.NetworkStatusQuery{Subsystem: "routing", View: "routes"})
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code != "IPC_RESPONSE_TOO_LARGE" {
		t.Fatal("response bound lost", err)
	}
	one, stopOne := startRuntimeTestServer(t, networkFixture(t), nil)
	defer stopOne()
	twoService := networkFixture(t)
	two, stopTwo := startRuntimeTestServer(t, twoService, nil)
	defer stopTwo()
	client = NewRuntimeClient(one)
	if _, err = client.NetworkServicesCapabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	client.SocketPath = two
	if _, err = client.NetworkServicesCapabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	if twoService.capCalls.Load() != 1 {
		t.Fatal("capabilities survived engine socket change")
	}
	client.networkMu.Lock()
	client.networkCaps.until = time.Now().Add(-time.Second)
	client.networkMu.Unlock()
	if _, err = client.NetworkServicesCapabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	if twoService.capCalls.Load() != 2 {
		t.Fatal("capability cache did not expire")
	}
}

func TestM5IPCLegacyServerUnknownOperationIsUnsupported(t *testing.T) {
	file, err := os.CreateTemp("", "m5-old-")
	if err != nil {
		t.Fatal(err)
	}
	socket := file.Name()
	file.Close()
	os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	defer os.Remove(socket)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		var r runtimeRequest
		if json.NewDecoder(conn).Decode(&r) != nil {
			return
		}
		_ = writeRuntimeResponse(conn, runtimeResponse{Version: RuntimeProtocolVersion, RequestID: r.RequestID, Code: "RUNTIME_ERROR", Error: `unsupported runtime operation "network_services.capabilities"`})
	}()
	_, err = NewRuntimeClient(socket).NetworkServicesCapabilities(context.Background())
	if !errors.Is(err, domain.ErrNetworkServicesUnsupported) {
		t.Fatal("legacy engine support was invented", err)
	}
	<-done
}

func TestRuntimeClientCancellationInterruptsConnectedRead(t *testing.T) {
	file, err := os.CreateTemp("", "m5-cancel-")
	if err != nil {
		t.Fatal(err)
	}
	socket := file.Name()
	file.Close()
	os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	defer os.Remove(socket)
	accepted := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		var r runtimeRequest
		_ = json.NewDecoder(conn).Decode(&r)
		close(accepted)
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()
	client := NewRuntimeClient(socket)
	client.QueryTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { _, e := client.RuntimeHealth(ctx); result <- e }()
	<-accepted
	cancel()
	select {
	case err = <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled query stayed connected until five-second deadline")
	}
	<-done
}
