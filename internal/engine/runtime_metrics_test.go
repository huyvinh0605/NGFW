package engine

import (
	"testing"

	"github.com/kltngfw/ngfw/internal/conntrack"
)

func TestM2KernelDeltaRequiresCompatibleCPUSamples(t *testing.T) {
	counter := func(v conntrack.CPUCounters) *uint32 { return v.Drop }
	a, b, c, zero := uint32(1), uint32(2), uint32(4), uint32(0)
	before := conntrack.KernelSample{BootID: "one", Namespace: "m2", CPUs: map[uint16]conntrack.CPUCounters{0: {Drop: &a}, 1: {Drop: &b}}}
	after := conntrack.KernelSample{BootID: "one", Namespace: "m2", CPUs: map[uint16]conntrack.CPUCounters{0: {Drop: &c}, 1: {Drop: &b}}}
	if delta := deltaCPU(before, after, counter); delta == nil || *delta != 3 {
		t.Fatalf("incorrect total: %v", delta)
	}
	if delta := deltaCPU(after, after, counter); delta == nil || *delta != 0 {
		t.Fatalf("known zero was unavailable: %v", delta)
	}
	after.CPUs[1] = conntrack.CPUCounters{Drop: &zero}
	if deltaCPU(before, after, counter) != nil {
		t.Fatal("counter reset was treated as a delta")
	}
	delete(after.CPUs, 1)
	after.CPUs[2] = conntrack.CPUCounters{Drop: &b}
	if deltaCPU(before, after, counter) != nil {
		t.Fatal("changed CPU set was treated as the same sample")
	}
}
