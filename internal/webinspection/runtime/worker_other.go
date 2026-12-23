//go:build !linux

package runtime

import (
	"context"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

type WorkerLauncher struct{}

func NewWorkerLauncher(context.Context, WorkerLaunchConfig) (*WorkerLauncher, error) {
	return nil, ErrResource
}
func (*WorkerLauncher) Spawn(context.Context, int) (waf.Process, waf.WorkerReceipt, error) {
	return nil, waf.WorkerReceipt{}, ErrResource
}
func (*WorkerLauncher) Cleanup() error                         { return ErrResource }
func (*WorkerLauncher) assignReservations([]*workerAllocation) {}
