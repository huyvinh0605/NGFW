package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
	"github.com/kltngfw/ngfw/internal/webinspection/waf/native"
)

func main() {
	if err := run(); err != nil {
		// Native/parser/OS errors can contain secrets and filesystem paths.
		// The supervisor records a typed startup failure, never raw stderr.
		fmt.Fprintln(os.Stderr, "WEB_WORKER_STOPPED")
		os.Exit(1)
	}
}

func run() error {
	control := os.NewFile(3, "supervisor-bootstrap")
	if control == nil {
		return waf.ErrUnavailable
	}
	b, err := waf.ReadBootstrap(control)
	_ = control.Close()
	if err != nil {
		return err
	}
	if os.Geteuid() == 0 || int(b.Parent.PID) != os.Getppid() {
		return waf.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", b.Socket)
	if err != nil {
		return waf.ErrUnavailable
	}
	conn, ok := raw.(*net.UnixConn)
	if !ok {
		raw.Close()
		return waf.ErrUnavailable
	}
	defer conn.Close()
	if completion.AuthenticatePeer(conn, b.Parent) != nil {
		return waf.ErrUnavailable
	}
	// Open only the fixed discard device, never a request-controlled file.
	native.PrepareAudit()
	// Install the OS guard before parsing any supplied rule. The supervisor separately
	// owns read-only bundles and cgroup memory/pid ceilings before launch.
	if err = restrictWorker(); err != nil {
		return err
	}
	h, err := native.Load(native.Config{RulesFile: b.RulesFile, RulesDigest: b.Artifacts.RulesDigest, ProfileDigest: b.Artifacts.ProfileDigest, LibraryDigest: b.Artifacts.LibraryDigest, Limits: b.Limits})
	if err != nil {
		return err
	}
	defer h.Close()
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if err = gateipc.WriteWebFrame(conn, waf.WorkerReady{Version: 1, Epoch: b.WorkerEpoch, Artifacts: b.Artifacts, NetworkDenied: true}); err != nil {
		return err
	}
	return waf.ServeWorker(context.Background(), conn, h, waf.WorkerConfig{Limits: b.Limits, Artifacts: b.Artifacts, IdleTimeout: time.Second})
}
