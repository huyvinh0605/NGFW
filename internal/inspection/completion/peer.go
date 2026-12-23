package completion

import "errors"

var ErrPeerIdentity = errors.New("UIE_PEER_IDENTITY_INVALID")

// PeerIdentity must be supplied by the trusted process supervisor. Never fill
// it from HELLO payload or accept the credentials that a connection claims.
// UID alone is insufficient to distinguish a restarted sensor incarnation.
type PeerIdentity struct {
	PID        int32
	UID, GID   uint32
	StartTicks uint64
	BootID     string
}
