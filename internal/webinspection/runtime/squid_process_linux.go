//go:build linux

package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func netNamespace(pid string) (uint64, error) {
	var info unix.Stat_t
	if unix.Stat("/proc/"+pid+"/ns/net", &info) != nil || info.Ino == 0 {
		return 0, ErrResource
	}
	return info.Ino, nil
}

// Start consumes the preparation once. It waits for both listeners owned by
// this exact non-root child, not for an arbitrary successful TCP connection.
// Close is abort/reap, not a graceful Squid drain acknowledgement.
func (p *SquidPreparation) Start(ctx context.Context, c SquidStartConfig) (SquidChildReceipt, error) {
	return p.startRegistered(ctx, c, nil)
}

// Registration runs after fork/exec and before readiness is published. Any
// connection arriving before registration is denied. Registering OS identity
// cannot activate request admission or grant forwarding.
func (p *SquidPreparation) startRegistered(ctx context.Context, c SquidStartConfig, register func(SquidChildReceipt) error) (SquidChildReceipt, error) {
	if p == nil || ctx == nil || ctx.Err() != nil || c.UID == 0 || c.GID == 0 || c.NamespaceInode == 0 || os.Geteuid() != 0 {
		return SquidChildReceipt{}, ErrResource
	}
	if ns, e := netNamespace("self"); e != nil || ns != c.NamespaceInode {
		return SquidChildReceipt{}, ErrResource
	}
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return SquidChildReceipt{}, ErrResource
	}
	r, err := p.verifyLocked(ctx)
	if err != nil {
		p.mu.Unlock()
		return SquidChildReceipt{}, err
	}
	p.started = true
	cleanupFailure := func(cause error) (SquidChildReceipt, error) {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return SquidChildReceipt{}, errors.Join(cause, p.Close(cleanup))
	}
	fail := func(cause error) (SquidChildReceipt, error) {
		p.mu.Unlock()
		return cleanupFailure(cause)
	}
	p.allocation, err = p.config.Capacity.reserve(p.config.Resources)
	if err != nil {
		return fail(err)
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail(ErrResource)
	}
	p.group, err = NewResourceGroup(p.config.CgroupParent, hex.EncodeToString(nonce[:]), p.config.Resources)
	if err != nil {
		return fail(err)
	}
	cmd := exec.Command(r.Binary, "-N", "-f", r.Configuration)
	cmd.Dir = p.dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "SENTINEL_WEB_DESCRIPTOR=" + r.Descriptor}
	// Fixed unprivileged identity; only TPROXY's required capability is retained.
	// No shell, inherited environment, extra args, setuid binary or daemon fork.
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.UID, Gid: c.GID, Groups: []uint32{}}, AmbientCaps: []uintptr{unix.CAP_NET_ADMIN}, Pdeathsig: syscall.SIGKILL}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	closeTLS, e := attachSquidTLS(cmd, p.config.HTTP.TLS, c.UID, c.GID)
	defer closeTLS()
	if e != nil {
		return fail(e)
	}
	if err = p.group.Start(cmd); err != nil {
		return fail(err)
	}
	p.cmd = cmd
	p.done = make(chan struct{})
	done := p.done
	go func() { p.waitErr = cmd.Wait(); close(done) }()
	p.child = SquidChildReceipt{NamespaceInode: c.NamespaceInode, HTTP: p.config.HTTP.HTTP, Internal: p.config.HTTP.Internal}
	p.child.Process, err = processIncarnation(cmd.Process.Pid, c.UID, c.GID)
	if err != nil {
		return fail(err)
	}
	if register != nil {
		if err = register(p.child); err != nil {
			return fail(err)
		}
	}
	p.mu.Unlock()
	deadline, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if receipt, e := p.Probe(deadline); e == nil {
			return receipt, nil
		}
		select {
		case <-done:
			return cleanupFailure(ErrResource)
		case <-deadline.Done():
			return cleanupFailure(deadline.Err())
		case <-tick.C:
		}
	}
}

// Probe reads bounded local kernel evidence. The supervisor must run it from
// its monitoring loop and publish a cached snapshot to HeartbeatResources.
func (p *SquidPreparation) Probe(ctx context.Context) (SquidChildReceipt, error) {
	if p == nil || ctx == nil {
		return SquidChildReceipt{}, ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.probeLocked(ctx)
}
func (p *SquidPreparation) probeLocked(ctx context.Context) (SquidChildReceipt, error) {
	if ctx.Err() != nil || !p.started || p.closed || p.cmd == nil || p.group == nil {
		return SquidChildReceipt{}, ErrResource
	}
	select {
	case <-p.done:
		return SquidChildReceipt{}, ErrResource
	default:
	}
	child := p.child
	pid := strconv.Itoa(int(child.Process.PID))
	ns, err := netNamespace(pid)
	if err != nil || ns != child.NamespaceInode {
		return SquidChildReceipt{}, ErrResource
	}
	status, err := readSquidProc("/proc/"+pid+"/status", 16384)
	if err != nil || !squidIdentityStatus(status, child.Process.UID, child.Process.GID) {
		return SquidChildReceipt{}, ErrResource
	}
	usage, err := p.group.Usage()
	if err != nil || !usage.Populated || usage.PIDs == 0 || usage.OOMKills != 0 {
		return SquidChildReceipt{}, ErrResource
	}
	listeners := []netip.AddrPort{child.HTTP, child.Internal}
	if p.config.HTTP.TLSRequired {
		listeners = append(listeners, p.config.HTTP.HTTPS)
	}
	if err = squidOwnedListeners(pid, listeners...); err != nil {
		return SquidChildReceipt{}, err
	}
	actual, err := processIncarnation(int(child.Process.PID), child.Process.UID, child.Process.GID)
	if err != nil || actual != child.Process || ctx.Err() != nil {
		return SquidChildReceipt{}, ErrResource
	}
	select {
	case <-p.done:
		return SquidChildReceipt{}, ErrResource
	default:
	}
	return child, nil
}
func readSquidProc(name string, maximum int) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", ErrResource
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(maximum+1)))
	if err != nil || len(b) > maximum {
		return "", ErrResource
	}
	return string(b), nil
}
func squidIdentityStatus(raw string, uid, gid uint32) bool {
	seen := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "Uid:" && f[0] != "Gid:" {
			continue
		}
		if len(f) != 5 {
			return false
		}
		want := uid
		if f[0] == "Gid:" {
			want = gid
		}
		for _, v := range f[1:] {
			n, e := strconv.ParseUint(v, 10, 32)
			if e != nil || uint32(n) != want {
				return false
			}
		}
		seen++
	}
	return seen == 2
}
func squidOwnedListeners(pid string, expected ...netip.AddrPort) error {
	owned, err := squidSocketInodes(pid)
	if err != nil {
		return err
	}
	raw, err := readSquidProc("/proc/"+pid+"/net/tcp", 1<<20)
	if err != nil {
		return err
	}
	found := map[netip.AddrPort]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "0A" || !owned[f[9]] {
			continue
		}
		a, err := squidTCPAddress(f[1])
		if err != nil {
			return err
		}
		found[a] = true
	}
	for _, a := range expected {
		if !found[a] {
			return ErrResource
		}
	}
	return nil
}

func squidSocketInodes(pid string) (map[string]bool, error) {
	f, err := os.Open("/proc/" + pid + "/fd")
	if err != nil {
		return nil, ErrResource
	}
	entries, err := f.ReadDir(2049)
	_ = f.Close()
	if err != nil && err != io.EOF || len(entries) > 2048 {
		return nil, ErrResource
	}
	owned := map[string]bool{}
	for _, entry := range entries {
		link, e := os.Readlink(filepath.Join("/proc", pid, "fd", entry.Name()))
		if e == nil && strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			owned[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	return owned, nil
}

func squidTCPAddress(value string) (netip.AddrPort, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || len(parts[0]) != 8 {
		return netip.AddrPort{}, ErrResource
	}
	ip, e := strconv.ParseUint(parts[0], 16, 32)
	if e != nil {
		return netip.AddrPort{}, ErrResource
	}
	port, e := strconv.ParseUint(parts[1], 16, 16)
	if e != nil {
		return netip.AddrPort{}, ErrResource
	}
	addr := netip.AddrFrom4([4]byte{byte(ip), byte(ip >> 8), byte(ip >> 16), byte(ip >> 24)})
	return netip.AddrPortFrom(addr, uint16(port)), nil
}
