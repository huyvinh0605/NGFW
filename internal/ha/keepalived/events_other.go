//go:build !linux

package keepalived

import "context"

type ProtectedEvents struct{}

func (ProtectedEvents) Open(context.Context) (EventStream, error) {
	return nil, haError("EVENTS", "M5_CAPABILITY_UNSUPPORTED")
}
