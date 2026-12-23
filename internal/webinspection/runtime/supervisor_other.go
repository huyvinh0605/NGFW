//go:build !linux

package runtime

import "context"

type Supervisor struct{}

func PrepareSupervisor(context.Context, context.Context, SupervisorConfig) (*Supervisor, error) {
	return nil, ErrResource
}
func (*Supervisor) Snapshot() (RuntimeObservation, error) { return RuntimeObservation{}, ErrResource }
func (*Supervisor) Activate(context.Context) error        { return ErrResource }
func (*Supervisor) Quiesce(context.Context) error         { return ErrResource }
func (*Supervisor) Close(context.Context) error           { return ErrResource }
func (*Supervisor) Run(context.Context) error             { return ErrResource }
