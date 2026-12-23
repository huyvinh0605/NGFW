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
	"sync"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"golang.org/x/sys/unix"
)

// SupervisorProcess owns only the root daemon process and its leaf cgroup.
// It is NOT a drain receipt or proof that the daemon's separately owned Squid,
// native, socket and staged-file resources have been reconciled. Callers must
// keep those reservations until their respective owners prove cleanup.
type SupervisorProcess struct {
	mu                             sync.Mutex
	cmd                            *exec.Cmd
	group                          *ResourceGroup
	allocation                     *workerAllocation
	control                        *net.UnixConn
	parent, peer                   completion.PeerIdentity
	config                         DaemonLaunchConfig
	done                           chan struct{}
	waitErr                        error
	startedAt                      time.Time
	closed, sent, stopping, forced bool
}

// StartSupervisorProcess never sends bootstrap before the caller has staged
// the returned Peer in Engine. A non-nil owner on error MUST be retained and
// closed/reconciled. No callback runs under a Config Manager lock here.
func StartSupervisorProcess(ctx context.Context, c DaemonLaunchConfig) (*SupervisorProcess, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || c.Resources.Validate() != nil || c.Capacity == nil || c.Bridge == nil || c.ICAP == nil || !squidPath(c.Binary) || !validDigest(c.SHA256) || trustedPath(c.Binary) != nil {
		return nil, ErrResource
	}
	info, err := os.Stat(c.Binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() < 1 || info.Size() > 128<<20 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return nil, ErrArtifact
	}
	if err = verifyFile(ctx, c.Binary, ArtifactFile{SHA256: c.SHA256, Bytes: gateipc.WebUint64(info.Size())}); err != nil {
		return nil, err
	}
	parent, err := processIncarnation(os.Getpid(), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		return nil, err
	}
	a, err := c.Capacity.reserve(c.Resources)
	if err != nil {
		return nil, err
	}
	p := &SupervisorProcess{config: c, parent: parent, allocation: a}
	fail := func(cause error) (*SupervisorProcess, error) {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return p, errors.Join(cause, p.Close(cleanup))
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail(ErrResource)
	}
	p.group, err = NewResourceGroup(c.CgroupParent, hex.EncodeToString(nonce[:]), c.Resources)
	if err != nil {
		return fail(err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fail(ErrResource)
	}
	pf, cf := os.NewFile(uintptr(pair[0]), "web-parent"), os.NewFile(uintptr(pair[1]), "web-child")
	defer pf.Close()
	defer cf.Close()
	conn, err := net.FileConn(pf)
	if err != nil {
		return fail(ErrResource)
	}
	var ok bool
	p.control, ok = conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return fail(ErrResource)
	}
	uf, err := c.Bridge.File()
	if err != nil {
		return fail(ErrResource)
	}
	defer uf.Close()
	lf, err := c.ICAP.File()
	if err != nil {
		return fail(ErrResource)
	}
	defer lf.Close()
	cmd := exec.Command(c.Binary)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
	cmd.ExtraFiles = []*os.File{cf, uf, lf}
	// The daemon also installs PDEATHSIG after locking its startup thread.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if err = p.group.Start(cmd); err != nil {
		return fail(err)
	}
	p.cmd, p.startedAt, p.done = cmd, time.Now(), make(chan struct{})
	go func() { p.waitErr = cmd.Wait(); close(p.done) }()
	p.peer, err = processIncarnation(cmd.Process.Pid, 0, uint32(os.Getegid()))
	if err != nil {
		return fail(err)
	}
	return p, nil
}

func (p *SupervisorProcess) Identity() (completion.PeerIdentity, completion.PeerIdentity, error) {
	if p == nil {
		return completion.PeerIdentity{}, completion.PeerIdentity{}, ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.closed || p.stopping {
		return completion.PeerIdentity{}, completion.PeerIdentity{}, ErrResource
	}
	select {
	case <-p.done:
		return completion.PeerIdentity{}, completion.PeerIdentity{}, ErrResource
	default:
	}
	return p.parent, p.peer, nil
}

// Bootstrap is single-use even on a partial write. It confirms local pins and
// inherited listener endpoints; only Engine registry heartbeats prove READY.
func (p *SupervisorProcess) Bootstrap(ctx context.Context, b SupervisorBootstrap) error {
	if p == nil || ctx == nil {
		return ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.stopping || p.sent || p.control == nil || ctx.Err() != nil {
		return ErrResource
	}
	p.sent = true
	defer p.control.Close()
	if b.Validate() != nil || b.Parent != p.parent || b.CgroupParent != p.config.CgroupParent || b.HTTP.BridgeSocket != p.config.Bridge.Addr().String() || b.HTTP.ICAP != p.config.ICAP.Addr().(*net.TCPAddr).AddrPort() {
		return ErrResource
	}
	for _, c := range b.Control.Components {
		if (c.Kind == "BROKER" || c.Kind == "ICAP") && c.ArtifactDigest != p.config.SHA256 {
			return ErrArtifact
		}
	}
	ns, err := netNamespace("self")
	if err != nil || ns != b.SquidStart.NamespaceInode {
		return ErrResource
	}
	deadline := p.startedAt.Add(4 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if !time.Now().Before(deadline) || p.control.SetWriteDeadline(deadline) != nil {
		return ErrResource
	}
	stop := context.AfterFunc(ctx, func() { p.control.Close() })
	defer stop()
	return errors.Join(gateipc.WriteWebFrame(p.control, b), ctx.Err())
}

// Reaped closes only after Wait returned for this exact owned child.
// A missing handle or a failed heartbeat cannot establish process exit.
func (p *SupervisorProcess) Reaped() <-chan struct{} {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done
}

func (p *SupervisorProcess) Wait(ctx context.Context) (DaemonExit, error) {
	if p == nil || ctx == nil {
		return DaemonExit{}, ErrResource
	}
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done == nil {
		return DaemonExit{}, ErrResource
	}
	select {
	case <-ctx.Done():
		return DaemonExit{}, ctx.Err()
	case <-done:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return DaemonExit{ExitCode: p.cmd.ProcessState.ExitCode(), Forced: p.forced}, p.waitErr
}

// Close waits before reclaiming the daemon slot. On timeout it kills ONLY its
// owned leaf cgroup and retains capacity; retry must observe Wait + empty group.
// A successful Close still says nothing about child-owner resource cleanup.
func (p *SupervisorProcess) Close(ctx context.Context) error {
	if p == nil || ctx == nil {
		return ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.stopping = true
	if p.control != nil {
		p.control.Close()
	}
	if p.cmd != nil {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-p.done:
			case <-ctx.Done():
				p.forced = true
				return errors.Join(ErrResourceBusy, ctx.Err(), p.group.Kill())
			}
		}
	}
	if p.group != nil {
		if err := p.group.Close(); err != nil {
			return err
		}
	}
	p.allocation.release()
	p.closed = true
	return nil
}
