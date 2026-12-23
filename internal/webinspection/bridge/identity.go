package bridge

import (
	"net"

	"github.com/kltngfw/ngfw/internal/inspection/completion"
)

// RegisteredPeer is supplied by the runtime supervisor from owned process
// identity. Reuse the existing kernel SO_PEERCRED/starttime/boot-ID validator.
// This is a runtime registration, never another connection/session tracker.
type RegisteredPeer struct {
	Runtime RuntimeBinding
	Process completion.PeerIdentity
}

func (p RegisteredPeer) Authenticate(conn *net.UnixConn) (RuntimeBinding, error) {
	if p.Runtime.Validate() != nil || completion.AuthenticatePeer(conn, p.Process) != nil {
		return RuntimeBinding{}, ErrProtocol
	}
	return p.Runtime, nil
}
