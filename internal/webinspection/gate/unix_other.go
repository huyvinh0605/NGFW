//go:build !linux

package gate

import "context"

func (*Server) ServeUnix(context.Context, string) error { return ErrRejected }
