package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection/requestchannel"
	"golang.org/x/net/http2"
)

// The real channel adapter and real Request Gate are exercised together. The
// authorizer is deliberately a fixture: these tests prove proxy wiring and
// ownership of raw replay, not completion by Suricata or engine policy lookup.
func TestInternalChannelCannotOpenRequestGateWithoutEngineDecision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow bool
		bytes int
		code  string
	}{
		{"timeout-close", false, 1 << 20, "GATE_INSPECTION_TIMEOUT"},
		{"timeout-open", true, 1 << 20, "GATE_INSPECTION_TIMEOUT"},
		{"capacity-close", false, 1, "GATE_QUEUE_FULL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			coordinator, _ := requestchannel.NewCoordinator(4)
			sink, _ := requestchannel.NewSink(coordinator, 4, time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- sink.Serve(ctx, l) }()
			t.Cleanup(func() { cancel(); coordinator.Close(); <-done })
			inspector, err := requestchannel.New(requestchannel.Config{
				Endpoint: netip.MustParseAddrPort(l.Addr().String()), Epoch: "test", Generation: 1,
				RulesetID: "fixture", RulesetHash: strings.Repeat("a", 64), MaxInFlight: 4, MaxBytes: tc.bytes, Timeout: 80 * time.Millisecond}, coordinator)
			if err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			z := gzip.NewWriter(&compressed)
			_, _ = io.WriteString(z, "payload after decompression")
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			raw := compressed.Bytes()
			var decisions atomic.Int32
			var dials atomic.Int32
			gate := &HTTP1RequestGate{Inspector: inspector,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					dials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, address)
				},
				Authorizer: RequestAuthorizerFunc(func(_ context.Context, e domain.ProxyRequestEvaluation, g uint64) (domain.RequestDecision, error) {
					decisions.Add(1)
					if dials.Load() != 0 {
						t.Error("origin dial before authorization")
					}
					if e.Inspection.Completed || e.Inspection.Coverage != domain.RequestCoverageUnavailable || e.Inspection.ErrorCode != tc.code {
						t.Errorf("invalid evidence %+v", e.Inspection)
					}
					d := allowRequestForTest(e)
					d.ReasonCode = tc.code
					if !tc.allow {
						d.Verdict = domain.RequestBlock
						d.HTTPStatus = 503
					}
					return d, nil
				}),
			}
			client, finished, arrivals := http1GateFixture(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, raw) || r.Header.Get("Content-Encoding") != "gzip" {
					t.Error("raw replay changed")
				}
				w.WriteHeader(200)
			}, gate)
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			head := fmt.Sprintf("POST /body HTTP/1.1\r\nHost: fixture.test\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(raw))
			if _, err := client.Write(append([]byte(head), raw...)); err != nil {
				t.Fatal(err)
			}
			r, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "POST"})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			_ = client.Close()
			wantStatus, wantCount := 503, int32(0)
			if tc.allow {
				wantStatus, wantCount = 200, 1
			}
			if r.StatusCode != wantStatus || arrivals.Load() != wantCount || dials.Load() != wantCount || decisions.Load() != 1 {
				t.Fatalf("status=%d arrivals=%d dials=%d decisions=%d", r.StatusCode, arrivals.Load(), dials.Load(), decisions.Load())
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("gate did not stop")
			}
			if n, b := inspector.Usage(); n != 0 || b != 0 {
				t.Fatal("channel quota leaked")
			}
			if gate.Stats().ActiveRequests != 0 {
				t.Fatal("gate quota leaked")
			}
		})
	}
}

func TestInternalChannelHTTP2FailuresRemainPerRequest(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := requestchannel.NewCoordinator(16)
	sink, _ := requestchannel.NewSink(c, 16, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	done := make(chan error, 1)
	go func() { done <- sink.Serve(ctx, l) }()
	defer func() { cancel(); c.Close(); <-done }()
	inspector, err := requestchannel.New(requestchannel.Config{
		Endpoint: netip.MustParseAddrPort(l.Addr().String()), Epoch: "h2-test", Generation: 1,
		RulesetID: "fixture", RulesetHash: strings.Repeat("a", 64), MaxInFlight: 16, MaxBytes: 1 << 20, Timeout: 150 * time.Millisecond}, c)
	if err != nil {
		t.Fatal(err)
	}
	var arrivals atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { arrivals.Add(1) }))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	clientRaw, proxyRaw := net.Pipe()
	defer clientRaw.Close()
	defer proxyRaw.Close()
	serverTLS := tls.Server(proxyRaw, &tls.Config{Certificates: upstream.TLS.Certificates, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
	clientTLS := tls.Client(clientRaw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
	handshake := make(chan error, 1)
	go func() { handshake <- serverTLS.HandshakeContext(ctx) }()
	if err := clientTLS.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddrPort(upstream.Listener.Addr().String())
	contexts := make(chan domain.RequestContext, 9)
	gate := &HTTP1RequestGate{Inspector: inspector, Roots: roots,
		Authorizer: RequestAuthorizerFunc(func(_ context.Context, e domain.ProxyRequestEvaluation, _ uint64) (domain.RequestDecision, error) {
			contexts <- e.Context.Clone()
			if e.Inspection.Completed || e.Inspection.Coverage != domain.RequestCoverageUnavailable {
				t.Error("failure became complete")
			}
			d := allowRequestForTest(e)
			d.Verdict = domain.RequestBlock
			d.HTTPStatus = 503
			d.ReasonCode = e.Inspection.ErrorCode
			return d, nil
		}),
	}
	gateDone := make(chan error, 1)
	go func() {
		gateDone <- gate.ServeHTTPConnection(ctx, serverTLS, ConnectionContext{
			TLS: true, ConnectionID: strings.Repeat("b", 32), ClientAddress: netip.MustParseAddrPort("192.0.2.1:50001"), OriginalDestination: target,
		}, domain.ProxyConnectionDecision{DecisionID: "connection", ConfigGeneration: 1, Action: domain.TLSGateDecrypt,
			UpstreamHost: "127.0.0.1", UpstreamIP: target.Addr().String(), UpstreamPort: int(target.Port())})
	}()
	client, err := (&http2.Transport{}).NewClientConn(clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	responses := make(chan error, 8)
	send := func(path string) error {
		r, _ := http.NewRequestWithContext(ctx, "POST", "https://127.0.0.1/"+path, strings.NewReader("body-"+path))
		response, err := client.RoundTrip(r)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		if response.StatusCode != 503 {
			return fmt.Errorf("status %d", response.StatusCode)
		}
		return nil
	}
	for j := 0; j < 8; j++ {
		go func(j int) { responses <- send(fmt.Sprint(j)) }(j)
	}
	for j := 0; j < 8; j++ {
		if err := <-responses; err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	if err := send("after-retirement"); err != nil {
		t.Fatalf("internal retirement closed downstream HTTP/2: %v", err)
	}
	ids := map[string]bool{}
	for j := 0; j < 9; j++ {
		value := <-contexts
		if ids[value.RequestID] || value.HTTPVersion != "HTTP/2.0" {
			t.Fatal("request correlation lost", value)
		}
		ids[value.RequestID] = true
	}
	if arrivals.Load() != 0 {
		t.Fatal("uninspected stream reached origin")
	}
	if n, b := inspector.Usage(); n != 0 || b != 0 {
		t.Fatal("channel quota leaked")
	}
	_ = client.Close()
	_ = clientRaw.Close()
	select {
	case <-gateDone:
	case <-ctx.Done():
		t.Fatal("gate did not stop")
	}
}
