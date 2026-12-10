package requestchannel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSinkRequiresRegisteredExactBytes(t *testing.T) {
	for _, mode := range []string{"valid", "unregistered", "modified", "truncated", "retired"} {
		t.Run(mode, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			c, _ := NewCoordinator(2)
			s, _ := NewSink(c, 2, time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx, l) }()
			t.Cleanup(func() {
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Errorf("serve: %v", err)
				}
				if s.Active() != 0 {
					t.Error("handler leaked")
				}
			})
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			wire := "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\nBODY"
			sum := sha256.Sum256([]byte(wire))
			b := Binding{ChannelID: "fixture", Bytes: len(wire), Digest: hex.EncodeToString(sum[:]), Deadline: time.Now().Add(time.Second),
				Local: netip.MustParseAddrPort(conn.LocalAddr().String()), Remote: netip.MustParseAddrPort(conn.RemoteAddr().String())}
			var pending *pending
			if mode != "unregistered" {
				pending, err = c.begin(b)
				if err != nil {
					t.Fatal(err)
				}
				defer c.end(b.ChannelID)
			}
			switch mode {
			case "modified":
				wire = strings.ReplaceAll(wire, "BODY", "EVIL")
			case "truncated":
				wire = wire[:len(wire)-1]
			case "retired":
				c.Close()
			}
			_, _ = io.WriteString(conn, wire)
			if mode == "truncated" {
				_ = conn.(*net.TCPConn).CloseWrite()
			}
			reply, _ := io.ReadAll(conn)
			if mode == "valid" {
				if !strings.HasPrefix(string(reply), "HTTP/1.1 204") {
					t.Fatalf("reply %q", reply)
				}
				select {
				case <-pending.result:
					t.Fatal("sink manufactured inspection completion")
				default:
				}
			} else if len(reply) != 0 {
				t.Fatalf("invalid copy acknowledged: %q", reply)
			}
		})
	}
}

func TestRetirementInterruptsInspectionAndRejectsLateReceipt(t *testing.T) {
	arrived := make(chan Binding, 1)
	i, c := fixture(t, func(conn net.Conn, c *Coordinator) {
		b, _, _, err := receive(conn, c)
		if err == nil {
			arrived <- b
		}
		_, _ = io.Copy(io.Discard, conn)
	})
	done := make(chan error, 1)
	go func() {
		r, err := i.InspectRequest(context.Background(), strings.Repeat("7", 32), request())
		if r.Completed || r.Coverage != "UNAVAILABLE" {
			done <- errors.New("retired result completed")
			return
		}
		done <- err
	}()
	var binding Binding
	select {
	case binding = <-arrived:
	case <-time.After(time.Second):
		t.Fatal("request not received")
	}
	c.Close()
	c.Close() // idempotent lifecycle cleanup
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("retirement waited for request deadline")
	}
	if err := c.Submit(Receipt{Binding: binding, Completed: true}); !errors.Is(err, ErrMismatch) {
		t.Fatal("late receipt accepted")
	}
	if _, err := i.InspectRequest(context.Background(), strings.Repeat("8", 32), request()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("retired coordinator reused")
	}
	if n, b := i.Usage(); n != 0 || b != 0 {
		t.Fatal("quota leaked", n, b)
	}
}

func TestSinkCancellationJoinsStalledPeers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewCoordinator(1)
	s, _ := NewSink(c, 1, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stalled peer blocked shutdown")
	}
	if s.Active() != 0 {
		t.Fatal("handler leaked")
	}
}
