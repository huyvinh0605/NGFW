package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestHeldBytesAdmissionIsAtomicAcrossClientsAndReleasesOnFailure(t *testing.T) {
	limits := domain.DefaultRequestGateConfig()
	limits.MaxHeldHTTPBytes, limits.MaxHeldHTTPBytesPerClient = 1500, 1000
	gate := &HTTP1RequestGate{Limits: limits}
	first := gate.byteLease(netip.MustParseAddr("192.0.2.1"))
	second := gate.byteLease(netip.MustParseAddr("192.0.2.2"))
	var wg sync.WaitGroup
	var accepted [2]bool
	for i, lease := range []*heldByteLease{first, second} {
		wg.Add(1)
		go func(i int, lease *heldByteLease) { defer wg.Done(); accepted[i] = lease.reserve(1000) }(i, lease)
	}
	wg.Wait()
	if accepted[0] == accepted[1] {
		t.Fatal("global byte reservation was not atomic")
	}
	if gate.Stats().HeldBytes != 1000 {
		t.Fatal(gate.Stats())
	}
	first.close()
	second.close()
	first.close()
	if gate.Stats().HeldBytes != 0 || len(gate.clientHeldBytes) != 0 {
		t.Fatal("leases leaked bytes")
	}
	lease := gate.byteLease(netip.MustParseAddr("192.0.2.1"))
	body, err := readGateRequestBody(context.Background(), io.NopCloser(bytes.NewReader(make([]byte, 2048))), 2048, lease)
	if !errors.Is(err, ErrHeldBytesFull) || body != nil {
		t.Fatalf("body grew beyond byte admission: %v", err)
	}
	lease.close()
	if gate.Stats().HeldBytes != 0 {
		t.Fatal("failed body kept a reservation")
	}
}

type recoveringRuntime struct {
	testManagedRuntime
	failure string
}

func (r *recoveringRuntime) Snapshot() domain.RequestGateHeartbeat {
	beat := r.testManagedRuntime.Snapshot()
	beat.FailureCode = r.failure
	if r.failure != "" {
		beat.WorkersReady = 0
	}
	return beat
}

func TestSupervisorKeepsRuntimeDuringWorkerRecovery(t *testing.T) {
	descriptor := testRuntimeDescriptor(1)
	runtime := &recoveringRuntime{}
	starts := 0
	supervisor := &RuntimeSupervisor{Synchronizer: runtimeSyncFunc(func(context.Context, domain.RequestGateHeartbeat) (domain.RequestGateRuntime, error) {
		return descriptor, nil
	}), Factory: func(context.Context, domain.RequestGateRuntime) (ManagedRuntime, error) {
		starts++
		return runtime, nil
	}}
	if err := supervisor.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtime.failure = "GATE_SENSOR_UNAVAILABLE"
	for i := 0; i < 3; i++ {
		if err := supervisor.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.closed || starts != 1 {
		t.Fatal("recoverable worker loss closed listeners")
	}
	runtime.failure = ""
	if err := supervisor.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runtime.closed || starts != 1 {
		t.Fatal("worker recovery replaced runtime")
	}
	supervisor.Close()
}
