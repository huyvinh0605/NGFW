// Package receiver drains inspection copies. It cannot connect to an origin and
// its HTTP acknowledgement is not an inspection verdict.
package receiver

import (
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type Config struct {
	MaxConnections int
	MaxBodyBytes   int64
	Timeout        time.Duration
}

func New(c Config) (*http.Server, error) {
	if c.MaxConnections < 1 || c.MaxConnections > 1024 || c.MaxBodyBytes < 1 || c.MaxBodyBytes > 4<<20 || c.Timeout <= 0 || c.Timeout > 30*time.Second {
		return nil, errors.New("invalid receiver limits")
	}
	s := &http.Server{ReadHeaderTimeout: c.Timeout, ReadTimeout: c.Timeout, WriteTimeout: c.Timeout, IdleTimeout: c.Timeout, MaxHeaderBytes: 64 << 10}
	s.SetKeepAlivesEnabled(false)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		if r.ContentLength < 0 || r.ContentLength > c.MaxBodyBytes || len(r.TransferEncoding) != 0 || r.Header.Get("Upgrade") != "" || r.Header.Get("Expect") != "" {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		n, err := io.Copy(io.Discard, io.LimitReader(r.Body, c.MaxBodyBytes+1))
		if err != nil || n != r.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return s, nil
}

// LimitListener reserves capacity before Accept, including connections that
// have not sent headers. Closing it also wakes an admission waiter.
func LimitListener(l net.Listener, max int) (net.Listener, error) {
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || max < 1 || max > 1024 {
		return nil, errors.New("bounded loopback listener required")
	}
	return &listener{Listener: l, slots: make(chan struct{}, max), done: make(chan struct{})}, nil
}

type listener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case l.slots <- struct{}{}:
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &connection{Conn: c, release: func() { <-l.slots }}, nil
}

func (l *listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type connection struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *connection) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
