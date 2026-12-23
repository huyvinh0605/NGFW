package internalchannel

import (
	"context"
	"encoding/hex"
)

// RequestIdentity is allocated by the proxy for the original downstream
// request. RequestOrdinal is not an HTTP/2 stream ID. Values are copied into
// the context so concurrent streams cannot mutate each other's registration.
type RequestIdentity struct {
	ConnectionID     string
	RequestOrdinal   uint64
	PolicyID         string
	ConfigGeneration uint64
}

type identityKey struct{}

// WithRequestIdentity attaches trusted proxy metadata, never HTTP input. The
// shared inspector rejects missing identity rather than inventing a connection.
func WithRequestIdentity(ctx context.Context, identity RequestIdentity) (context.Context, error) {
	if ctx == nil || len(identity.ConnectionID) != 32 || identity.RequestOrdinal == 0 ||
		identity.PolicyID == "" || identity.ConfigGeneration == 0 {
		return nil, ErrMismatch
	}
	if _, err := hex.DecodeString(identity.ConnectionID); err != nil {
		return nil, ErrMismatch
	}
	return context.WithValue(ctx, identityKey{}, identity), nil
}
