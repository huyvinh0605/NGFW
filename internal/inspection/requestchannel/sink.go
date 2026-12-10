package requestchannel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Sink terminates the inspection copy, never the user's upstream request.
// The existing Request Gate retains the original body and owns replay after
// engine authorization. Receiving all bytes here is NOT inspection completion.
type Sink struct {
	coordinator *Coordinator
	limit       int
	timeout     time.Duration
	mu          sync.Mutex
	active      int
}

func NewSink(c *Coordinator, limit int, timeout time.Duration) (*Sink, error) {
	if c == nil || limit < 1 || limit > 1024 || timeout <= 0 || timeout > 30*time.Second {
		return nil, ErrUnavailable
	}
	return &Sink{coordinator: c, limit: limit, timeout: timeout}, nil
}

func (s *Sink) Active() int { s.mu.Lock(); defer s.mu.Unlock(); return s.active }

// Serve owns l and the accepted internal connections until it returns. Only
// loopback TCP listeners are accepted. Cancel closes all connections and joins
// every handler; it does not invalidate a coordinator shared with another sink.
func (s *Sink) Serve(ctx context.Context, l net.Listener) error {
	if ctx == nil || l == nil {
		return ErrUnavailable
	}
	addr, err := netip.ParseAddrPort(l.Addr().String())
	if err != nil || !addr.Addr().IsLoopback() {
		return ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer func() { cancel(); _ = l.Close(); wg.Wait(); stop() }()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		s.mu.Lock()
		if s.active >= s.limit {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.active++
		s.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { s.mu.Lock(); s.active--; s.mu.Unlock() }()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			_ = s.receive(conn)
		}()
	}
}

func (s *Sink) receive(conn net.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(s.timeout)); err != nil {
		return err
	}
	// The inspector registers after connect and before its first write. Waiting
	// for one byte avoids an accept/register race, while unregistered peers have
	// a bounded deadline and consume at most one handler slot.
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return err
	}
	local, e1 := netip.ParseAddrPort(conn.RemoteAddr().String())
	remote, e2 := netip.ParseAddrPort(conn.LocalAddr().String())
	if e1 != nil || e2 != nil {
		return ErrMismatch
	}
	b, ok := s.coordinator.Lookup(local, remote)
	if !ok || b.Bytes < 1 {
		return ErrMismatch
	}
	if err := conn.SetDeadline(minDeadline(b.Deadline, time.Now().Add(s.timeout))); err != nil {
		return err
	}
	h := sha256.New()
	_, _ = h.Write(first[:])
	// Hash in a bounded scratch buffer, with no second full-body allocation.
	buf := make([]byte, min(32<<10, b.Bytes))
	n, err := io.CopyBuffer(h, io.LimitReader(conn, int64(b.Bytes-1)), buf)
	if err != nil {
		return err
	}
	if n != int64(b.Bytes-1) || hex.EncodeToString(h.Sum(nil)) != b.Digest || !time.Now().Before(b.Deadline) {
		return ErrMismatch
	}
	// Recheck after reading: cancellation/retirement must not revive a binding.
	if current, ok := s.coordinator.Lookup(local, remote); !ok || current != b {
		return ErrUnavailable
	}
	// Identical synthetic response semantics to the PCAP inspection copy. This
	// response is only for HTTP parser progress; no Receipt is submitted here.
	_, err = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	return err
}

func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
