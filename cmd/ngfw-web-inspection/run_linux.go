//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection/completion"
	webruntime "github.com/kltngfw/ngfw/internal/webinspection/runtime"
	"golang.org/x/sys/unix"
)

// FD3 is a connected Unix stream from the root Engine parent. FD4/FD5 are
// prebound Bridge/ICAP listeners. The parent retains pathname/inode cleanup,
// closes its duplicate listener descriptors after spawn, and must stage exact
// profile files and register this child's identity before sending bootstrap.
// There are no flags/env options that bypass the authenticated bootstrap.
func run(ctx context.Context) (err error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || len(os.Args) != 1 {
		return webruntime.ErrResource
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent := os.Getppid()
	if parent <= 1 || unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGTERM), 0, 0, 0) != nil || os.Getppid() != parent {
		return webruntime.ErrResource
	}
	f := os.NewFile(3, "engine-bootstrap")
	if f == nil {
		return webruntime.ErrResource
	}
	raw, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return webruntime.ErrResource
	}
	defer raw.Close()
	control, ok := raw.(*net.UnixConn)
	if !ok {
		return webruntime.ErrResource
	}
	stop := context.AfterFunc(ctx, func() { control.Close() })
	defer stop()
	if err = control.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	b, err := webruntime.ReadSupervisorBootstrap(control)
	if err != nil || int(b.Parent.PID) != parent || b.Parent.UID != 0 || completion.AuthenticatePeer(control, b.Parent) != nil || os.Getppid() != parent {
		return webruntime.ErrResource
	}
	control.Close()
	// No resources are created before the parent/process identity is verified.
	u, err := inheritedListener(4)
	if err != nil {
		return err
	}
	defer u.Close()
	bridge, ok := u.(*net.UnixListener)
	if !ok {
		return webruntime.ErrResource
	}
	bridge.SetUnlinkOnClose(false)
	l, err := inheritedListener(5)
	if err != nil {
		return err
	}
	defer l.Close()
	icap, ok := l.(*net.TCPListener)
	if !ok {
		return webruntime.ErrResource
	}
	capacity, err := webruntime.NewWorkerCapacity(b.Capacity)
	if err != nil {
		return err
	}
	prepare, cancel := context.WithTimeout(ctx, 30*time.Second)
	owner, err := webruntime.PrepareBootstrap(prepare, ctx, b, bridge, icap, capacity)
	cancel()
	if owner != nil {
		defer func() {
			cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			err = errors.Join(err, owner.Close(cleanup))
		}()
	}
	if err != nil {
		return err
	}
	return owner.Run(ctx)
}

func inheritedListener(fd uintptr) (net.Listener, error) {
	f := os.NewFile(fd, "engine-listener")
	if f == nil {
		return nil, webruntime.ErrResource
	}
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, webruntime.ErrResource
	}
	return l, nil
}
