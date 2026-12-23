//go:build linux

package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// WorkerLauncher supplies waf.Pool.Start without importing the native adapter.
// Each slot is single-use; replacement requires a newly prepared runtime. No
// crash/restart can silently recycle an old socket, process or worker epoch.
type WorkerLauncher struct {
	mu       sync.Mutex
	config   WorkerLaunchConfig
	parent   completion.PeerIdentity
	used     []bool
	reserved []*workerAllocation
	owned    []*launchedWorker
	closed   bool
}

func NewWorkerLauncher(ctx context.Context, c WorkerLaunchConfig) (*WorkerLauncher, error) {
	if os.Geteuid() != 0 {
		return nil, ErrResource
	}
	if _, _, err := c.validate(ctx); err != nil {
		return nil, err
	}
	parent, err := processIncarnation(os.Getpid(), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		return nil, err
	}
	c.Profile.Configuration = append([]byte(nil), c.Profile.Configuration...)
	return &WorkerLauncher{config: c, parent: parent, used: make([]bool, c.Count)}, nil
}

// This reads a PID only for a child we just started (or our own parent identity).
// SO_PEERCRED is subsequently checked against it by waf.OwnProcess. Signalling
// and Wait always use the original exec.Cmd, never a reconstructed PID handle.
func processIncarnation(pid int, uid, gid uint32) (completion.PeerIdentity, error) {
	if pid < 1 {
		return completion.PeerIdentity{}, ErrResource
	}
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return completion.PeerIdentity{}, ErrResource
	}
	end := strings.LastIndexByte(string(raw), ')')
	if end < 0 {
		return completion.PeerIdentity{}, ErrResource
	}
	fields := strings.Fields(string(raw)[end+1:])
	if len(fields) <= 19 {
		return completion.PeerIdentity{}, ErrResource
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return completion.PeerIdentity{}, ErrResource
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) == "" {
		return completion.PeerIdentity{}, ErrResource
	}
	return completion.PeerIdentity{PID: int32(pid), UID: uid, GID: gid, StartTicks: ticks, BootID: strings.TrimSpace(string(boot))}, nil
}

func (l *WorkerLauncher) Spawn(ctx context.Context, slot int) (waf.Process, waf.WorkerReceipt, error) {
	if l == nil || ctx == nil {
		return nil, waf.WorkerReceipt{}, ErrResource
	}
	l.mu.Lock()
	if l.closed || slot < 0 || slot >= len(l.used) || l.used[slot] {
		l.mu.Unlock()
		return nil, waf.WorkerReceipt{}, ErrResource
	}
	l.used[slot] = true
	var allocation *workerAllocation
	if len(l.reserved) != 0 {
		allocation = l.reserved[slot]
	}
	l.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, l.config.StartupTimeout)
	defer cancel()
	// Revalidate just before exec; root-owned non-writable ancestors prevent a
	// worker or API client replacing files between verification and execution.
	binary, library, err := l.config.validate(ctx)
	if err != nil {
		allocation.release()
		return nil, waf.WorkerReceipt{}, err
	}
	if allocation == nil {
		allocation, err = l.config.Capacity.reserve(l.config.Resources)
		if err != nil {
			return nil, waf.WorkerReceipt{}, err
		}
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		allocation.release()
		return nil, waf.WorkerReceipt{}, ErrResource
	}
	epoch := hex.EncodeToString(nonce[:])
	p := &launchedWorker{allocation: allocation}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		allocation.release()
		return nil, waf.WorkerReceipt{}, ErrResource
	}
	l.owned = append(l.owned, p)
	l.mu.Unlock()
	// Close may race startup. The per-resource lock covers acquisition until
	// ownership is handed to Pool; no returned process is ever untracked.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return nil, waf.WorkerReceipt{}, ErrResource
	}
	fail := func(e error) (waf.Process, waf.WorkerReceipt, error) {
		if p.process != nil {
			return p, waf.WorkerReceipt{}, e
		}
		_ = p.cleanupLocked() // retains allocation and handle if cleanup fails
		return nil, waf.WorkerReceipt{}, e
	}
	p.group, err = NewResourceGroup(l.config.CgroupParent, epoch, l.config.Resources)
	if err != nil {
		return fail(err)
	}
	p.dir = filepath.Join(l.config.SocketRoot, "w-"+epoch)
	if err = os.Mkdir(p.dir, 0710); err != nil {
		p.dir = ""
		return fail(ErrResource)
	}
	info, err := os.Lstat(p.dir)
	if err != nil {
		return fail(ErrResource)
	}
	p.directory = info
	if err = os.Chown(p.dir, 0, int(l.config.GID)); err != nil {
		return fail(ErrResource)
	}
	// mkdir is filtered by the service umask; the pinned worker group
	// must be able to traverse its own socket directory.
	if err = os.Chmod(p.dir, 0710); err != nil {
		return fail(ErrResource)
	}
	name := filepath.Join(p.dir, "w.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	if err != nil {
		return fail(ErrResource)
	}
	listener.SetUnlinkOnClose(false)
	defer listener.Close()
	p.socket, err = os.Lstat(name)
	if err != nil {
		return fail(ErrResource)
	}
	if os.Chown(name, 0, int(l.config.GID)) != nil || os.Chmod(name, 0660) != nil {
		return fail(ErrResource)
	}
	read, write, err := os.Pipe()
	if err != nil {
		return fail(ErrResource)
	}
	defer read.Close()
	defer write.Close()
	b := waf.Bootstrap{Version: 1, Socket: name, RulesFile: l.config.RulesFile, WorkerEpoch: epoch, Parent: l.parent, Artifacts: l.config.Artifacts, Limits: l.config.Limits}
	if b.Validate() != nil {
		return fail(ErrResource)
	}
	cmd := exec.Command(binary)
	cmd.Dir = p.dir
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=1", "LD_LIBRARY_PATH=" + filepath.Dir(library)}
	cmd.ExtraFiles = []*os.File{read}
	// nil stdio maps to /dev/null: no unbounded pipe or sensitive parser output.
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: l.config.UID, Gid: l.config.GID, Groups: []uint32{}}, Pdeathsig: syscall.SIGKILL}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err = p.group.Start(cmd); err != nil {
		return fail(err)
	}
	// Immediately acquire cleanup ownership even before a socket is accepted.
	p.process, _ = waf.OwnProcess(cmd, nil, completion.PeerIdentity{})
	read.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close(); write.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if listener.SetDeadline(deadline) != nil {
		return fail(ErrResource)
	}
	if err = gateipc.WriteWebFrame(write, b); err != nil {
		return fail(ErrResource)
	}
	write.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		return fail(ErrResource)
	}
	identity, err := processIncarnation(cmd.Process.Pid, l.config.UID, l.config.GID)
	if err != nil {
		conn.Close()
		return fail(err)
	}
	// Re-wrap the same exec.Cmd before Wait is transferred to Pool. The first
	// wrapper has never been exposed or waited; no second reaper is started.
	p.process, err = waf.OwnProcess(cmd, conn, identity)
	if err != nil {
		return fail(ErrResource)
	}
	if conn.SetDeadline(deadline) != nil {
		return fail(ErrResource)
	}
	interrupt := context.AfterFunc(ctx, func() { conn.Close() })
	receipt, err := waf.ReadWorkerReady(conn, b)
	stopped := interrupt()
	if err != nil || !stopped || ctx.Err() != nil {
		return fail(ErrResource)
	}
	if conn.SetDeadline(time.Time{}) != nil {
		return fail(ErrResource)
	}
	return p, receipt, nil
}

type launchedWorker struct {
	mu                sync.Mutex
	process           waf.Process
	group             *ResourceGroup
	dir               string
	directory, socket os.FileInfo
	allocation        *workerAllocation
	stopping, reaped  bool
}

func (p *launchedWorker) Connection() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.process == nil {
		return nil
	}
	return p.process.Connection()
}
func (p *launchedWorker) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopping = true
	var errs []error
	if p.group != nil {
		errs = append(errs, p.group.Kill())
	}
	if p.process != nil && !p.reaped {
		errs = append(errs, p.process.Kill())
	}
	return errors.Join(errs...)
}
func (p *launchedWorker) Wait() error {
	p.mu.Lock()
	process := p.process
	p.mu.Unlock()
	var err error
	if process != nil {
		err = process.Wait()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reaped = true
	return errors.Join(err, p.cleanupLocked())
}

// Retain resource capacity when ownership cannot be proven, even after child
// reap. This is separate from the body's native-owner lease, released by Pool.
func (p *launchedWorker) cleanupLocked() error {
	if p.process != nil && !p.reaped {
		return ErrResourceBusy
	}
	if p.group != nil {
		if err := p.group.Close(); err != nil {
			return err
		}
		p.group = nil
	}
	if p.dir != "" {
		actual, err := os.Lstat(p.dir)
		if err != nil || p.directory == nil || !os.SameFile(actual, p.directory) {
			return ErrResource
		}
		if p.socket != nil {
			name := filepath.Join(p.dir, "w.sock")
			actual, err = os.Lstat(name)
			if err != nil || !os.SameFile(actual, p.socket) || os.Remove(name) != nil {
				return ErrResource
			}
			p.socket = nil
		}
		if err = os.Remove(p.dir); err != nil {
			return ErrResource
		}
		p.dir = ""
	}
	p.allocation.release()
	return nil
}

// Cleanup is called after Pool.Close has proved child reaping. It never waits
// indefinitely or infers death from elapsed time. Repeating it reconciles a
// previously busy cgroup; failed cleanup keeps capacity reserved.
func (l *WorkerLauncher) Cleanup() error {
	if l == nil {
		return ErrResource
	}
	l.mu.Lock()
	l.closed = true
	for i, a := range l.reserved {
		if !l.used[i] {
			a.release()
			l.used[i] = true
		}
	}
	owned := append([]*launchedWorker(nil), l.owned...)
	l.mu.Unlock()
	var errs []error
	for _, p := range owned {
		p.mu.Lock()
		p.stopping = true
		errs = append(errs, p.cleanupLocked())
		p.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Only PrepareNativePools supplies reservations, before exposing the launcher.
func (l *WorkerLauncher) assignReservations(a []*workerAllocation) { l.reserved = a }
