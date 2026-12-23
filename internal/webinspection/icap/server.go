package icap

import (
	"bufio"
	"context"
	"errors"
	"net"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

// RequestHandler is implemented by the ICAP transaction coordinator. A handler
// must claim the one-time broker ticket and retain the reserved body before it
// invokes WAF/engine. Server provides no default clean/allow implementation.
type RequestHandler interface {
	HandleREQMOD(context.Context, Envelope, *bufio.Reader, net.Conn) error
}

type Server struct {
	Limits           Limits
	Tag              string
	Workers, Pending int
	Timeout          time.Duration
	// The supervisor supplies authentication bound to the accepted local peer
	// access-control receipt. ClaimICAP separately authenticates each ticket.
	Authorize func(context.Context, net.Conn) error
	Handler   RequestHandler
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if s == nil || !s.Limits.valid() || s.Handler == nil || s.Authorize == nil {
		return ErrFraming
	}
	// Validate the tag before accepting any connection.
	if err := WriteOptions(discardWriter{}, s.Tag); err != nil {
		return err
	}
	return gateipc.ServeBoundedLoopback(ctx, listener, s.Workers, s.Pending, s.Timeout, s.serveConn)
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if s.Authorize(ctx, conn) != nil || ctx.Err() != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, 8192)
	e, err := ReadEnvelope(reader, s.Limits)
	if err != nil {
		if ctx.Err() == nil {
			_ = writeString(conn, "ICAP/1.0 400 Bad Request\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	if e.Method == "OPTIONS" {
		_ = WriteOptions(conn, s.Tag)
		return
	}
	// Exactly one transaction per connection. A partial response or processing
	// error closes transport; no 204/bypass or second response is synthesized.
	observed := &responseConn{Conn: conn}
	err = s.Handler.HandleREQMOD(ctx, e, reader, observed)
	if observed.written == 0 && ctx.Err() == nil && (errors.Is(err, ErrFraming) || errors.Is(err, body.ErrBodyMalformed)) {
		_ = writeString(conn, "ICAP/1.0 400 Bad Request\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n")
	}
}

type responseConn struct {
	net.Conn
	written uint64
}

func (c *responseConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.written += uint64(n)
	}
	return n, err
}
