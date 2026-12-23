//go:build !linux

package completion

import "net"

// Never emulate Linux peer authentication on unsupported operating systems.
func AuthenticatePeer(_ *net.UnixConn, _ PeerIdentity) error { return ErrPeerIdentity }
