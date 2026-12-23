//go:build linux

package waf

import (
	"net"
	"os"
	"os/exec"
	"sync"

	"github.com/kltngfw/ngfw/internal/inspection/completion"
)

// ownedProcess uses exec.Cmd's original child handle. It never signals a PID
// received over IPC or reacquires an unrelated process after PID recycling.
type ownedProcess struct {
	cmd      *exec.Cmd
	conn     *net.UnixConn
	waitOnce sync.Once
	waitErr  error
}

// OwnProcess transfers Wait responsibility from the supervisor to the pool.
// Reuses the existing SO_PEERCRED + boot/start-time verifier. On authentication
// failure the non-nil process is still returned for exact child cleanup.
func OwnProcess(cmd *exec.Cmd, conn *net.UnixConn, identity completion.PeerIdentity) (Process, error) {
	if cmd == nil || cmd.Process == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ErrUnavailable
	}
	p := &ownedProcess{cmd: cmd, conn: conn}
	if conn == nil || int(identity.PID) != cmd.Process.Pid || completion.AuthenticatePeer(conn, identity) != nil {
		return p, ErrUnavailable
	}
	return p, nil
}
func (p *ownedProcess) Connection() net.Conn {
	if p.conn == nil {
		return nil
	}
	return p.conn
}
func (p *ownedProcess) Kill() error {
	err := p.cmd.Process.Kill()
	if err == os.ErrProcessDone {
		return nil
	}
	return err
}
func (p *ownedProcess) Wait() error {
	p.waitOnce.Do(func() { p.waitErr = p.cmd.Wait() })
	return p.waitErr
}
