package waf

import (
	"bufio"
	"context"
	"net"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
)

// NativeBackend is implemented only in the worker executable. Inspect must
// destroy the native transaction before returning. Close destroys its loaded
// rules. Cancellation never claims to interrupt a native call: the parent owns
// the process deadline, Kill and Wait.
type NativeBackend interface {
	Inspect(WorkerJob) (NativeResult, error)
	Close() error
}

type WorkerConfig struct {
	Limits      WorkerLimits
	Artifacts   ArtifactIdentity
	IdleTimeout time.Duration
}

// ServeWorker serves one already authenticated private supervisor connection.
// Loading native rules/identity handshake precedes this function. It processes
// exactly one job at a time, clears the attachment before acknowledging, and
// exits on malformed/stale input instead of attempting stream resynchronization.
func ServeWorker(ctx context.Context, conn net.Conn, backend NativeBackend, c WorkerConfig) error {
	if conn == nil || backend == nil {
		return ErrUnavailable
	}
	defer conn.Close()
	defer backend.Close()
	if ctx == nil || !c.Artifacts.valid() || c.IdleTimeout < time.Millisecond || c.IdleTimeout > 30*time.Second {
		return ErrUnavailable
	}
	if _, err := c.Limits.headerCap(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	reader := bufio.NewReaderSize(conn, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := conn.SetDeadline(time.Now().Add(c.IdleTimeout)); err != nil {
			return err
		}
		// An idle loaded worker is reusable. Only a timeout before any byte of
		// the next frame is an idle wake-up; partial frames remain fatal.
		if _, err := reader.Peek(1); err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() && reader.Buffered() == 0 && ctx.Err() == nil {
				continue
			}
			return err
		}
		job, err := ReadWorkerJob(reader, c.Limits)
		if err != nil {
			return err
		}
		binding := job.Header.Binding
		if binding.RuntimeEpoch != c.Artifacts.RuntimeEpoch || binding.ProfileDigest != c.Artifacts.ProfileDigest || binding.RulesDigest != c.Artifacts.RulesDigest {
			job.Close()
			return ErrEvidence
		}
		deadline := time.Now().Add(time.Duration(job.Header.RemainingMS) * time.Millisecond)
		if err = conn.SetDeadline(deadline); err != nil {
			job.Close()
			return err
		}
		result, err := backend.Inspect(job)
		job.Close() // The parent's NativeOwner may be released only after this.
		if err != nil {
			return ErrUnavailable
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		if _, err = SanitizeNativeResult(result, binding); err != nil {
			return err
		}
		if result.Matches == nil {
			result.Matches = NativeMatches{}
		}
		if result.PhasesRun == nil {
			result.PhasesRun = []uint8{}
		}
		if err = gateipc.WriteWebFrame(conn, result); err != nil {
			return err
		}
	}
}
