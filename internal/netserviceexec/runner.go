// Package netserviceexec is the bounded privileged execution boundary for M5.
// Candidate supplies typed intent, never executable names or shell commands.
package netserviceexec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

type ToolID string

const (
	VTYSH      ToolID = "vtysh"
	FRRReload  ToolID = "frr-reload"
	HAProxy    ToolID = "haproxy"
	Keepalived ToolID = "keepalived"
	IP         ToolID = "ip"
	NFT        ToolID = "nft"
	Systemctl  ToolID = "systemctl"
)

type CommandPhase string

const (
	Prepare        CommandPhase = "PREPARE"
	Snapshot       CommandPhase = "SNAPSHOT"
	Reserve        CommandPhase = "RESERVE"
	Apply          CommandPhase = "APPLY"
	Verify         CommandPhase = "VERIFY"
	FinalizeVerify CommandPhase = "FINALIZE_VERIFY"
	Restore        CommandPhase = "RESTORE"
	Status         CommandPhase = "STATUS"
)

type Command struct {
	Tool         ToolID
	Phase        CommandPhase
	Args         []string
	Stdin        []byte
	SecretOutput bool
}
type Result struct {
	Stdout, Stderr []byte
	ExitCode       int
	Truncated      bool
	HadStderr      bool // retained even when secret-bearing diagnostics are discarded
}
type Runner interface {
	Run(context.Context, Command) (Result, error)
}

type ExecRunner struct {
	paths                    map[ToolID]string
	timeout                  time.Duration
	stdoutLimit, stderrLimit int
	verify                   func(string) error
}

// NewRunner has no IO and does not inspect or start daemons. Availability is
// checked only on an explicit Prepare/recovery, never by a disabled constructor.
func NewRunner() *ExecRunner {
	return &ExecRunner{paths: map[ToolID]string{VTYSH: "/usr/bin/vtysh", FRRReload: "/usr/lib/frr/frr-reload.py", HAProxy: "/usr/sbin/haproxy", Keepalived: "/usr/sbin/keepalived", IP: "/usr/sbin/ip", NFT: "/usr/sbin/nft", Systemctl: "/usr/bin/systemctl"}, timeout: 10 * time.Second, stdoutLimit: 2 << 20, stderrLimit: 64 << 10, verify: verifyExecutable}
}
func commandError(c Command, code string, cause error) error {
	return &ns.AdapterError{Subsystem: string(c.Tool), Phase: string(c.Phase), Code: code, Cause: cause}
}
func validPhase(p CommandPhase) bool {
	switch p {
	case Prepare, Snapshot, Reserve, Apply, Verify, FinalizeVerify, Restore, Status:
		return true
	}
	return false
}
func (r *ExecRunner) Run(ctx context.Context, c Command) (Result, error) {
	path, ok := r.paths[c.Tool]
	if !ok || !filepath.IsAbs(path) || !validPhase(c.Phase) || len(c.Args) > 256 || len(c.Stdin) > 2<<20 {
		return Result{}, commandError(c, "M5_FIELD_INVALID", nil)
	}
	for _, a := range c.Args {
		if len(a) > 4096 || strings.ContainsAny(a, "\x00\r\n") {
			return Result{}, commandError(c, "M5_FIELD_INVALID", nil)
		}
	}
	if e := r.verify(path); e != nil {
		return Result{}, commandError(c, "M5_TOOL_UNAVAILABLE", e)
	}
	timeout := r.timeout
	if c.Phase == Apply || c.Phase == Restore || c.Phase == Reserve {
		timeout = 30 * time.Second
	}
	if c.Phase == Status {
		timeout = 1500 * time.Millisecond
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(callCtx, path, c.Args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1", "NGFW_M5_PHASE=" + string(c.Phase)}
	if c.Tool == FRRReload {
		cmd.Env = append(cmd.Env, "PYTHONWARNINGS=ignore::SyntaxWarning")
	}
	cmd.Stdin = bytes.NewReader(c.Stdin)
	cmd.WaitDelay = 250 * time.Millisecond
	configureProcess(cmd)
	stdout := &limitedOutput{max: r.stdoutLimit, cancel: cancel}
	stderr := &limitedOutput{max: r.stderrLimit, cancel: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	result := Result{Stdout: stdout.data(), Stderr: stderr.data(), Truncated: stdout.truncated() || stderr.truncated()}
	result.HadStderr = len(result.Stderr) != 0
	if cmd.ProcessState != nil {
		result.ExitCode = cmd.ProcessState.ExitCode()
	} else {
		result.ExitCode = -1
	}
	// Raw stderr can quote authentication lines from staged configs.
	if c.SecretOutput {
		result.Stderr = nil
	}
	if result.Truncated {
		return result, commandError(c, "M5_OUTPUT_LIMIT", nil)
	}
	if callCtx.Err() != nil {
		return result, commandError(c, "M5_TIMEOUT", callCtx.Err())
	}
	if err != nil {
		return result, commandError(c, "M5_APPLY_FAILED", err)
	}
	return result, nil
}

type limitedOutput struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	overflow bool
	cancel   context.CancelFunc
}

func (b *limitedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	left := b.max - b.buf.Len()
	if left < 0 {
		left = 0
	}
	if n > left {
		b.buf.Write(p[:left])
		b.overflow = true
		b.cancel()
	} else {
		b.buf.Write(p)
	}
	return n, nil
}
func (b *limitedOutput) data() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}
func (b *limitedOutput) truncated() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.overflow }

func verifyExecutable(path string) error {
	// Installed tool paths may be symlinks (e.g. /usr/sbin/ip). Resolve them,
	// then verify each ancestor and final owner/mode before exec.
	real, e := filepath.EvalSymlinks(path)
	if e != nil {
		return e
	}
	for p := real; ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || !privilegedOwner(info) {
			return errors.New("unsafe installed tool ownership or mode")
		}
		if p == real && (!info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0) {
			return errors.New("installed tool is not executable")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}

var _ io.Writer = (*limitedOutput)(nil)
