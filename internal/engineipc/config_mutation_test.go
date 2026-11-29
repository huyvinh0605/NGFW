package engineipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type pairedConfigService struct {
	fakeRuntimeService
	caps      domain.NetworkServicesCapabilities
	commits   atomic.Int32
	rollbacks atomic.Int32
	budget    atomic.Int64
}

func pairedCaps() domain.NetworkServicesCapabilities {
	return domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing", "wan", "load-balancer", "ha"}, ConfigMutationTimeoutMS: domain.NetworkConfigMutationTimeoutMS}
}
func (s *pairedConfigService) NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error) {
	return s.caps, nil
}
func (s *pairedConfigService) NetworkServicesStatus(context.Context, domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
}
func (s *pairedConfigService) CommitConfig(ctx context.Context, _ domain.Config, _ uint64, _, _, _ string) (domain.ConfigVersion, error) {
	s.commits.Add(1)
	d, _ := ctx.Deadline()
	s.budget.Store(int64(time.Until(d)))
	return domain.ConfigVersion{Version: 8}, nil
}
func (s *pairedConfigService) RollbackConfig(ctx context.Context, _, _, _ string) (domain.ConfigVersion, error) {
	s.rollbacks.Add(1)
	d, _ := ctx.Deadline()
	s.budget.Store(int64(time.Until(d)))
	return domain.ConfigVersion{Version: 9}, nil
}

func TestM5PairedConfigBudgets(t *testing.T) {
	service := &pairedConfigService{caps: pairedCaps()}
	socket, stop := startRuntimeTestServer(t, service, nil)
	defer stop()
	client := NewRuntimeClient(socket)
	// A tiny legacy mutation budget must not cut a negotiated config request.
	client.MutationTimeout = time.Nanosecond
	target := domain.Config{NetworkServices: &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true}}}
	if v, err := client.CommitConfig(context.Background(), target, 7, "test", "", "same-commit"); err != nil || v.Version != 8 {
		t.Fatal(v, err)
	}
	if got := time.Duration(service.budget.Load()); got < 189*time.Second || got > 190*time.Second {
		t.Fatal("server did not negotiate 190s", got)
	}
	if v, err := client.RollbackConfig(context.Background(), "test", "", "same-rollback"); err != nil || v.Version != 9 {
		t.Fatal(v, err)
	}
	if service.commits.Load() != 1 || service.rollbacks.Load() != 1 {
		t.Fatal("unexpected retry")
	}
	if client.MutationTimeout != time.Nanosecond || client.QueryTimeout != 2*time.Second {
		t.Fatal("negotiation modified shared client defaults")
	}
	server := NewRuntimeServer("unused", service)
	for _, op := range []string{"runtime_health", "network_services.status", "revoke_session", "terminate_session", "add_temporary_block", "remove_temporary_block"} {
		_, budget, err := server.requestPolicy(context.Background(), op)
		if err != nil {
			t.Fatal(err)
		}
		want := 2 * time.Second
		if isMutation(op) {
			want = 60 * time.Second
		}
		if budget != want {
			t.Fatal(op, budget)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	policyCtx, _, err := server.requestPolicy(ctx, "commit_config")
	if err != nil {
		t.Fatal(err)
	}
	child, stopChild := context.WithTimeout(policyCtx, 190*time.Second)
	defer stopChild()
	deadline, _ := child.Deadline()
	if time.Until(deadline) > 100*time.Millisecond {
		t.Fatal("parent deadline was extended")
	}
}

func TestM5UnsupportedCannotWrite(t *testing.T) {
	service := &pairedConfigService{caps: domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}}}
	socket, stop := startRuntimeTestServer(t, service, nil)
	defer stop()
	client := NewRuntimeClient(socket)
	target := domain.Config{NetworkServices: &domain.NetworkServicesConfig{Schema: 1}}
	if _, err := client.CommitConfig(context.Background(), target, 7, "test", "", "id"); !unsupportedCapability(err) {
		t.Fatal(err)
	}
	if service.commits.Load() != 0 {
		t.Fatal("read-only capability authorized mutation")
	}
	// Raw v3 clients must also be rejected by the server, before delegation.
	raw, _ := json.Marshal(map[string]any{"config": target, "operation_id": "raw"})
	_, err := NewRuntimeServer("unused", service).dispatch(context.Background(), runtimeRequest{Operation: "commit_config", Payload: raw})
	if !unsupportedCapability(err) || service.commits.Load() != 0 {
		t.Fatal("raw client bypassed capability gate", err)
	}
	if _, err = client.CommitConfig(context.Background(), domain.Config{}, 7, "test", "", "legacy"); err != nil {
		t.Fatal("legacy commit broken", err)
	}
	if got := time.Duration(service.budget.Load()); got < 59*time.Second || got > 60*time.Second {
		t.Fatal("read-only service changed legacy budget", got)
	}
	oldSocket, stopOld := startRuntimeTestServer(t, fakeRuntimeService{}, nil)
	defer stopOld()
	oldClient := NewRuntimeClient(oldSocket)
	if _, err = oldClient.CommitConfig(context.Background(), domain.Config{}, 0, "test", "", "legacy"); err != nil {
		t.Fatal("optional interface became mandatory", err)
	}
	if _, err = oldClient.CommitConfig(context.Background(), target, 0, "test", "", "m5"); !unsupportedCapability(err) {
		t.Fatal(err)
	}
}

func TestM5FeatureAndSocketFences(t *testing.T) {
	service := &pairedConfigService{caps: pairedCaps()}
	socket, stop := startRuntimeTestServer(t, service, nil)
	defer stop()
	client := NewRuntimeClient(socket)
	ctx, err := client.negotiateConfigMutation(context.Background(), &domain.NetworkServicesConfig{Schema: 1}, "id")
	if err != nil {
		t.Fatal(err)
	}
	oldSocket, stopOld := startRuntimeTestServer(t, fakeRuntimeService{}, nil)
	defer stopOld()
	client.SocketPath = oldSocket
	if err = client.call(ctx, "commit_config", map[string]any{"operation_id": "id"}, nil, true); !unsupportedCapability(err) {
		t.Fatal("negotiation followed replacement socket", err)
	}
	staleIdentity := ctx.Value(configPolicyKey{}).(configPolicy)
	staleIdentity.path = client.SocketPath
	staleCtx := context.WithValue(context.Background(), configPolicyKey{}, staleIdentity)
	if err = client.call(staleCtx, "commit_config", map[string]any{"operation_id": "id"}, nil, true); !unsupportedCapability(err) {
		t.Fatal("matching path hid changed socket identity", err)
	}
	if service.commits.Load() != 0 {
		t.Fatal("socket fence ran after mutation")
	}
	for _, op := range []string{"commit_config", "rollback_config"} {
		payload, _ := json.Marshal(map[string]any{"config": domain.Config{}, "operation_id": ""})
		_, err := NewRuntimeServer("unused", service).dispatch(context.Background(), runtimeRequest{Operation: op, Payload: payload})
		if !errors.Is(err, domain.ErrNetworkStatusQuery) {
			t.Fatal("paired mutation without stable operation ID", op, err)
		}
	}
	caps := pairedCaps()
	caps.Supported = []string{"routing"}
	if domain.NetworkServicesMutationSupported(caps, &domain.NetworkServicesConfig{Schema: 1, HA: &domain.VRRPConfig{}}) {
		t.Fatal("unsupported disabled subtree was accepted")
	}
	for _, n := range []*domain.NetworkServicesConfig{{Schema: 2}, {Schema: 1, WAN: &domain.WANMultiLinkConfig{}}} {
		if domain.NetworkServicesMutationSupported(caps, n) {
			t.Fatal(n)
		}
	}
}

func TestM5LostReplyNotRetried(t *testing.T) {
	// Use a real socket transport and lose only the mutation response. Capability
	// negotiation succeeds; the client must return ambiguity without resubmitting.
	service := &pairedConfigService{caps: pairedCaps()}
	socket, stop := startRuntimeTestServer(t, service, nil)
	defer stop()
	client := NewRuntimeClient(socket)
	ctx, err := client.negotiateConfigMutation(context.Background(), nil, "same-id")
	if err != nil {
		t.Fatal(err)
	}
	// Interpose a single accepted connection after negotiation, using a separate
	// listener whose identity is explicitly negotiated for this test connection.
	listener, err := net.Listen("unix", t.TempDir()+"/drop.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client.SocketPath = listener.Addr().String()
	file, err := os.Stat(client.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx = context.WithValue(ctx, configPolicyKey{}, configPolicy{path: client.SocketPath, file: file, capabilities: pairedCaps()})
	calls := atomic.Int32{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		var req runtimeRequest
		if json.NewDecoder(conn).Decode(&req) == nil && req.Operation == "commit_config" {
			calls.Add(1)
		}
	}()
	err = client.call(ctx, "commit_config", map[string]string{"operation_id": "same-id"}, new(domain.ConfigVersion), true)
	if err == nil {
		t.Fatal("lost reply became success")
	}
	<-done
	if calls.Load() != 1 {
		t.Fatal("mutation retried after lost reply")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("EOF was misreported as a known timeout")
	}
}
