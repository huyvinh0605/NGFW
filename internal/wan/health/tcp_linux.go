//go:build linux

package health

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func probeTCP(ctx context.Context, t ProbeTarget) ProbeResult {
	return dialTCP(ctx, t, func(raw syscall.RawConn, device string) error {
		var bindErr error
		e := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
		})
		if e != nil {
			return e
		}
		return bindErr
	})
}

// Every call constructs a new Dialer/socket and binds that socket exactly once
// before connect. There is no DNS, reused socket or unbound fallback path.
func dialTCP(ctx context.Context, t ProbeTarget, bind func(syscall.RawConn, string) error) ProbeResult {
	started := time.Now()
	probeCtx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(t.Source.AsSlice())}, KeepAlive: -1,
		ControlContext: func(_ context.Context, network, _ string, raw syscall.RawConn) error {
			if network != "tcp4" {
				return syscall.EAFNOSUPPORT
			}
			return bind(raw, t.Interface)
		}}
	conn, e := d.DialContext(probeCtx, "tcp4", net.JoinHostPort(t.Address.String(), strconv.Itoa(int(t.Port))))
	if conn != nil {
		_ = conn.Close()
	}
	out := ProbeResult{Elapsed: time.Since(started)}
	switch {
	case ctx.Err() != nil:
		out.State, out.Reason = "UNKNOWN", "PROBE_CANCELLED"
	case e == nil:
		out.State = "UP"
	case errors.Is(e, syscall.EPERM), errors.Is(e, syscall.EACCES), errors.Is(e, syscall.ENOPROTOOPT), errors.Is(e, syscall.EOPNOTSUPP):
		out.State, out.Reason = "UNKNOWN", "M5_CAPABILITY_UNSUPPORTED"
	case errors.Is(e, syscall.ENODEV), errors.Is(e, syscall.EADDRNOTAVAIL), errors.Is(e, syscall.EAFNOSUPPORT):
		out.State, out.Reason = "UNKNOWN", "PROBE_BIND_UNAVAILABLE"
	default:
		out.State, out.Reason = "DOWN", "PROBE_CONNECT_FAILED"
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
			out.Reason = "PROBE_TIMEOUT"
		}
	}
	return out
}
