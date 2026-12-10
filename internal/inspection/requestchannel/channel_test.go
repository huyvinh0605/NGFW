package requestchannel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/requestpcap"
)

func fixture(t *testing.T, handle func(net.Conn, *Coordinator)) (*Inspector, *Coordinator) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewCoordinator(8)
	i, err := New(Config{Endpoint: netip.MustParseAddrPort(listener.Addr().String()), Epoch: "sensor-1", RulesetID: "test",
		RulesetHash: strings.Repeat("a", 64), Generation: 7, MaxInFlight: 1, MaxBytes: 1 << 20, Timeout: time.Second}, c)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		handle(conn, c)
	}()
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("server did not exit")
		}
	})
	return i, c
}

func request() inspection.GateHTTPRequest {
	return inspection.GateHTTPRequest{Method: "POST", Host: "fixture.test", Path: "/submit", HTTPVersion: "HTTP/2.0",
		Body: []byte("q=payload"), Headers: http.Header{"Authorization": {"secret"}, "Content-Encoding": {"gzip"}, "X-Test": {"first", "second"}}}
}

func receive(conn net.Conn, c *Coordinator) (Binding, *http.Request, []byte, error) {
	r, e := http.ReadRequest(bufio.NewReader(conn))
	if e != nil {
		return Binding{}, nil, nil, e
	}
	body, e := io.ReadAll(r.Body)
	r.Body.Close()
	b, ok := c.Lookup(netip.MustParseAddrPort(conn.RemoteAddr().String()), netip.MustParseAddrPort(conn.LocalAddr().String()))
	if !ok {
		return Binding{}, nil, nil, ErrMismatch
	}
	return b, r, body, e
}

func TestTCPHTTPResponseCannotAuthorize(t *testing.T) {
	i, _ := fixture(t, func(conn net.Conn, c *Coordinator) {
		_, _, _, _ = receive(conn, c)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	r, e := i.InspectRequest(ctx, strings.Repeat("1", 32), request())
	if !errors.Is(e, context.DeadlineExceeded) || r.Completed || r.ErrorCode != "GATE_INSPECTION_TIMEOUT" {
		t.Fatalf("response authorized: %+v %v", r, e)
	}
	if n, b := i.Usage(); n != 0 || b != 0 {
		t.Fatal("quota leaked", n, b)
	}
}

func TestTrustedReceiptBindingAndSingleUse(t *testing.T) {
	// Synthetic trusted completion tests the adapter ONLY, not stock Suricata.
	serverErr := make(chan error, 1)
	var bound Binding
	i, c := fixture(t, func(conn net.Conn, c *Coordinator) {
		b, r, body, e := receive(conn, c)
		if e != nil {
			serverErr <- e
			return
		}
		bound = b
		if string(body) != "q=payload" || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Encoding") != "" || len(r.Header.Values("X-Test")) != 2 {
			serverErr <- errors.New("HTTP view changed")
			return
		}
		mutations := []func(*Binding){func(x *Binding) { x.Generation++ }, func(x *Binding) { x.Epoch = "old" }, func(x *Binding) { x.Digest = "wrong" }, func(x *Binding) { x.RulesetHash = "wrong" }, func(x *Binding) { x.RequestID = "wrong" }, func(x *Binding) { x.Bytes++ }, func(x *Binding) { x.Local = netip.MustParseAddrPort("127.0.0.1:1") }, func(x *Binding) { x.Deadline = x.Deadline.Add(time.Second) }}
		for _, mutate := range mutations {
			bad := b
			mutate(&bad)
			if !errors.Is(c.Submit(Receipt{Binding: bad, Completed: true}), ErrMismatch) {
				serverErr <- errors.New("stale/mismatched receipt accepted")
				return
			}
		}
		if !errors.Is(c.Submit(Receipt{Binding: b}), ErrMismatch) {
			serverErr <- errors.New("incomplete receipt accepted")
			return
		}
		if e = c.Submit(Receipt{Binding: b, Completed: true}); e != nil {
			serverErr <- e
			return
		}
		if !errors.Is(c.Submit(Receipt{Binding: b, Completed: true}), ErrMismatch) {
			serverErr <- errors.New("duplicate accepted")
			return
		}
		serverErr <- nil
	})
	r, e := i.InspectRequest(context.Background(), strings.Repeat("2", 32), request())
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if e != nil || !r.Completed {
		t.Fatalf("valid trusted receipt: %+v %v", r, e)
	}
	if !errors.Is(c.Submit(Receipt{Binding: bound, Completed: true}), ErrMismatch) {
		t.Fatal("late receipt accepted")
	}
	if n, b := i.Usage(); n != 0 || b != 0 {
		t.Fatal("quota leaked")
	}
}

func TestCapacityAndCancelRelease(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	i, _ := fixture(t, func(conn net.Conn, c *Coordinator) { _, _, _, _ = receive(conn, c); close(arrived); <-release })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := i.InspectRequest(ctx, strings.Repeat("3", 32), request()); done <- e }()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("missing request")
	}
	_, e := i.InspectRequest(context.Background(), strings.Repeat("4", 32), request())
	if !errors.Is(e, ErrCapacity) {
		t.Fatal(e)
	}
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("cancel not observed")
	}
	if n, b := i.Usage(); n != 0 || b != 0 {
		t.Fatal("quota leaked")
	}
}

func TestWireEqualsPCAPHTTPView(t *testing.T) {
	r := request()
	wire, e := requestpcap.HTTPBytes(r)
	if e != nil {
		t.Fatal(e)
	}
	size, e := requestpcap.HTTPSize(r)
	if e != nil || size != len(wire) {
		t.Fatal("incorrect reservation")
	}
	pcap, e := requestpcap.Build(r, 1)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(pcap), string(wire)) {
		t.Fatal("small request differs from PCAP view")
	}
	r.Headers.Set("X-Injected", "safe\r\nEvil: yes")
	if _, e = requestpcap.HTTPSize(r); e == nil {
		t.Fatal("header injection accepted")
	}
}

func TestRejectNonLocalEndpointAndInvalidConfig(t *testing.T) {
	c, _ := NewCoordinator(1)
	_, e := New(Config{Endpoint: netip.MustParseAddrPort("192.0.2.1:80")}, c)
	if e == nil {
		t.Fatal("external channel allowed")
	}
}
