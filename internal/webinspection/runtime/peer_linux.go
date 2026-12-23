//go:build linux

package runtime

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

// peerGuard registers exactly one child incarnation. A local TCP connection is
// not trusted merely because it came from loopback or presents an ICAP token.
type peerGuard struct {
	mu                   sync.RWMutex
	runtime              bridge.RuntimeBinding
	child                SquidChildReceipt
	registered, disabled bool
}

func (g *peerGuard) register(c SquidChildReceipt) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.registered || g.disabled || g.runtime.Validate() != nil || c.Process.PID < 1 || c.Process.StartTicks == 0 || c.NamespaceInode == 0 {
		return ErrResource
	}
	g.child = c
	g.registered = true
	return nil
}
func (g *peerGuard) disable() { g.mu.Lock(); g.disabled = true; g.mu.Unlock() }
func (g *peerGuard) current() (SquidChildReceipt, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.registered || g.disabled {
		return SquidChildReceipt{}, ErrResource
	}
	return g.child, nil
}
func (g *peerGuard) unix(c *net.UnixConn) (bridge.RuntimeBinding, error) {
	child, err := g.current()
	if err != nil {
		return bridge.RuntimeBinding{}, err
	}
	return (bridge.RegisteredPeer{Runtime: g.runtime, Process: child.Process}).Authenticate(c)
}
func (g *peerGuard) tcp(ctx context.Context, c net.Conn) error {
	if ctx == nil || ctx.Err() != nil || c == nil {
		return ErrResource
	}
	child, err := g.current()
	if err != nil {
		return err
	}
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return ErrResource
	}
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || !local.IP.IsLoopback() || !remote.IP.IsLoopback() {
		return ErrResource
	}
	pid := strconv.Itoa(int(child.Process.PID))
	ns, err := netNamespace(pid)
	if err != nil || ns != child.NamespaceInode {
		return ErrResource
	}
	status, err := readSquidProc("/proc/"+pid+"/status", 16384)
	if err != nil || !squidIdentityStatus(status, child.Process.UID, child.Process.GID) {
		return ErrResource
	}
	owned, err := squidSocketInodes(pid)
	if err != nil {
		return err
	}
	raw, err := readSquidProc("/proc/"+pid+"/net/tcp", 1<<20)
	if err != nil {
		return err
	}
	matched := false
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "01" || !owned[f[9]] {
			continue
		}
		src, e := squidTCPAddress(f[1])
		if e != nil {
			continue
		}
		dst, e := squidTCPAddress(f[2])
		if e != nil {
			continue
		}
		if src == remote.AddrPort() && dst == local.AddrPort() {
			matched = true
			break
		}
	}
	actual, err := processIncarnation(int(child.Process.PID), child.Process.UID, child.Process.GID)
	current, e := g.current()
	if !matched || err != nil || actual != child.Process || e != nil || current != child || ctx.Err() != nil {
		return ErrResource
	}
	return nil
}
