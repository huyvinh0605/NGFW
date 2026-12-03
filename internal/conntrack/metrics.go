package conntrack

import "context"

type CPUCounters struct {
	InsertFailed, Drop, EarlyDrop *uint32
}

type KernelSample struct {
	BootID, Namespace string
	Count, Max        *uint64
	CPUs              map[uint16]CPUCounters
}

type KernelMetricsSource interface {
	KernelMetrics(context.Context) KernelSample
}
