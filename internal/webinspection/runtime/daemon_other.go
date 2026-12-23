//go:build !linux

package runtime

import (
	"context"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
)

type SupervisorProcess struct{}

func (*SupervisorProcess) Reaped() <-chan struct{} { return nil }

func StartSupervisorProcess(context.Context, DaemonLaunchConfig) (*SupervisorProcess, error) {
	return nil, ErrResource
}
func (*SupervisorProcess) Identity() (completion.PeerIdentity, completion.PeerIdentity, error) {
	return completion.PeerIdentity{}, completion.PeerIdentity{}, ErrResource
}
func (*SupervisorProcess) Bootstrap(context.Context, SupervisorBootstrap) error { return ErrResource }
func (*SupervisorProcess) Wait(context.Context) (DaemonExit, error)             { return DaemonExit{}, ErrResource }
func (*SupervisorProcess) Close(context.Context) error                          { return ErrResource }
