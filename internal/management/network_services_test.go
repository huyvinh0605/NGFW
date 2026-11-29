package management

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/auth"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engineipc"
	"github.com/kltngfw/ngfw/internal/networkservices/status"
)

type networkAPIClock struct{}

func (networkAPIClock) Now() time.Time    { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }
func (networkAPIClock) BoottimeNS() int64 { return int64(time.Second) }

type networkAPIRuntime struct {
	*runtimeAPIFake
	*status.Runtime
}

func TestM5HTTPThroughIPC(t *testing.T) {
	clock := networkAPIClock{}
	r, err := status.NewRuntime(clock, domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"ha"}, Limits: map[string]uint64{"page": 200}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := status.Snapshot{Generation: 7, ObservedAt: clock.Now(), Views: []status.View{{Subsystem: "ha", Name: "groups", Status: domain.SubsystemStatus{State: "READY", Configured: true, Reachable: true, Applied: true, Operational: true}}}}
	for _, id := range []string{"vip-A", "vip-B"} {
		snapshot.Views[0].Items = append(snapshot.Views[0].Items, domain.NetworkStatusItem{Kind: "vrrp_group", VRRPGroup: &domain.VRRPGroupStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: id, Generation: 7, ObservedAt: clock.Now()}, State: "BACKUP", Addresses: []string{"10.0.0.2/24"}}})
	}
	if err = r.Cache.Publish(snapshot); err != nil {
		t.Fatal(err)
	}
	base := &runtimeAPIFake{}
	service := networkAPIRuntime{base, r}
	socket := t.TempDir() + "/engine.sock"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engineipc.NewRuntimeServer(socket, service).Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, e := net.DialTimeout("unix", socket, 10*time.Millisecond)
		if e == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("IPC server not ready", e)
		}
		time.Sleep(time.Millisecond)
	}
	a := newRuntimeAPIForTest(t, base)
	a.Runtime = engineipc.NewRuntimeClient(socket)
	a.Token = "test-master"
	a.Auth = auth.NewStore(time.Minute)
	if err = a.Auth.AddUser("viewer", "viewer", "temporary test password", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	viewer, _, err := a.Auth.Login("viewer", "temporary test password")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(a.Handler())
	defer server.Close()
	get := func(path, token string, want int) json.RawMessage {
		t.Helper()
		request, _ := http.NewRequest("GET", server.URL+path, nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, e := http.DefaultClient.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		var body struct {
			Success bool            `json:"success"`
			Data    json.RawMessage `json:"data"`
			Error   struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if e = json.NewDecoder(response.Body).Decode(&body); e != nil {
			t.Fatal(e)
		}
		if response.StatusCode != want || body.Success != (want == 200) {
			t.Fatalf("%s status=%d want=%d code=%s", path, response.StatusCode, want, body.Error.Code)
		}
		return body.Data
	}
	for _, path := range []string{"/api/v1/network-services/capabilities", "/api/v1/network-services/status?subsystem=ha"} {
		get(path, "", 401)
		get(path, "invalid", 401)
		get(path, viewer, 200)
	}
	for _, suffix := range []string{"subsystem=ha&limit=0", "subsystem=ha&limit=201", "subsystem=ha&limit=1&limit=2", "subsystem=ha&command=show+running-config", "subsystem=ha&view=routes", "subsystem=routing&view=routes&filter=10.0.0.1%2F24", "subsystem=routing&view=bgp-received", "subsystem=ha&cursor=" + strings.Repeat("a", 1025)} {
		get("/api/v1/network-services/status?"+suffix, viewer, 400)
	}
	get("/api/v1/network-services/capabilities?exec=ip", viewer, 400)
	var first domain.NetworkStatusPage
	if err = json.Unmarshal(get("/api/v1/network-services/status?subsystem=ha&limit=1", viewer, 200), &first); err != nil {
		t.Fatal(err)
	}
	if first.Items[0].Record().ID != "vip-A" || !first.HasMore {
		t.Fatal(first)
	}
	var second domain.NetworkStatusPage
	if err = json.Unmarshal(get("/api/v1/network-services/status?subsystem=ha&limit=1&cursor="+first.NextCursor, viewer, 200), &second); err != nil {
		t.Fatal(err)
	}
	if second.Items[0].Record().ID != "vip-B" || second.SnapshotID != first.SnapshotID || second.HasMore {
		t.Fatal(second)
	}
	if err = r.Cache.Invalidate(8); err != nil {
		t.Fatal(err)
	}
	get("/api/v1/network-services/status?subsystem=ha&limit=1&cursor="+first.NextCursor, viewer, 409)
	get("/api/v1/network-services/status?subsystem=ha", viewer, 503)
	request, _ := http.NewRequest("POST", server.URL+"/api/v1/network-services/status", nil)
	request.Header.Set("Authorization", "Bearer "+a.Token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 405 {
		t.Fatal(response.StatusCode)
	}
	if base.commitCalls != 0 || len(base.events.Items) != 0 {
		t.Fatal("status reads mutated config/events")
	}
}

type brokenNetworkAPIRuntime struct {
	*runtimeAPIFake
	err  error
	wait bool
}

func (r brokenNetworkAPIRuntime) NetworkServicesStatus(ctx context.Context, _ domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	if r.wait {
		<-ctx.Done()
		return domain.NetworkStatusPage{}, ctx.Err()
	}
	return domain.NetworkStatusPage{}, r.err
}
func (r brokenNetworkAPIRuntime) NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error) {
	return domain.NetworkServicesCapabilities{}, r.err
}

func TestM5ReadErrorsAreBoundedAndNeverExposePrivateDiagnostics(t *testing.T) {
	base := &runtimeAPIFake{}
	a := newRuntimeAPIForTest(t, base)
	a.Token = "token"
	for _, tt := range []struct {
		err    error
		status int
		code   string
	}{{errors.New("secret /etc/ngfw/secrets/private native stderr"), 503, "M5_TOOL_UNAVAILABLE"}, {domain.ErrNetworkServicesUnsupported, 503, "M5_CAPABILITY_UNSUPPORTED"}, {domain.ErrNetworkStatusCapacity, 429, "RESOURCE_EXHAUSTED"}, {context.DeadlineExceeded, 504, "DEADLINE_EXCEEDED"}} {
		a.Runtime = brokenNetworkAPIRuntime{runtimeAPIFake: base, err: tt.err}
		w := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/api/v1/network-services/status?subsystem=ha", nil)
		request.Header.Set("Authorization", "Bearer token")
		a.Handler().ServeHTTP(w, request)
		if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.code) || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	a.Runtime = base
	w := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/api/v1/network-services/capabilities", nil)
	request.Header.Set("Authorization", "Bearer token")
	a.Handler().ServeHTTP(w, request)
	if w.Code != 503 {
		t.Fatal("legacy client advertised M5", w.Code)
	}
	a.Runtime = brokenNetworkAPIRuntime{runtimeAPIFake: base, wait: true}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	request = httptest.NewRequest("GET", "/api/v1/network-services/status?subsystem=ha", nil).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer token")
	started := time.Now()
	a.Handler().ServeHTTP(httptest.NewRecorder(), request)
	if time.Since(started) > time.Second {
		t.Fatal("HTTP cancellation did not reach status reader")
	}
}
