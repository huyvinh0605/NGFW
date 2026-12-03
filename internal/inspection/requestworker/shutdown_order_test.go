package requestworker

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownKeepsBusyArtifactsUntilSessionCloseCompletes(t *testing.T) {
	config := poolConfig(t)
	config.RequestTimeout = 5 * time.Second
	started := make(chan string, 1)
	closing := make(chan struct{})
	release := make(chan struct{})
	var announce, releaseOnce sync.Once
	var closeCalls atomic.Int32
	factory := func(context.Context, int) (Session, error) {
		return &fakeSession{
			run: func(ctx context.Context, pcap, _ string) ([]byte, error) {
				started <- filepath.Dir(pcap)
				<-ctx.Done()
				return nil, ctx.Err()
			},
			close: func() {
				closeCalls.Add(1)
				announce.Do(func() { close(closing) })
				<-release
			},
		}, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	defer func() {
		releaseOnce.Do(func() { close(release) })
		pool.Close()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			t.Error("shutdown did not finish after releasing the close barrier")
		}
	}()
	go func() { _, _ = pool.Inspect(context.Background(), "held-at-shutdown", sampleRequest()) }()
	var job string
	select {
	case job = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("job did not reach the session")
	}
	go func() { pool.Close(); close(closed) }()
	select {
	case <-closing:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not reach the session close barrier")
	}
	// The real process Close waits for cmd.Wait. Hold that boundary and verify
	// that shutdown cancellation cannot clean a submitted job ahead of it.
	until := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(until) {
		if _, err := os.Stat(job); err != nil {
			t.Fatalf("submitted job removed before session Close completed: %v", err)
		}
		if stats := pool.Stats(); stats.InFlightItems != 1 {
			t.Fatalf("reservation released before session Close completed: %+v", stats)
		}
		time.Sleep(time.Millisecond)
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown failed to join the retired worker")
	}
	if _, err := os.Stat(job); !os.IsNotExist(err) {
		t.Fatalf("job was not cleaned after session Close completed: %v", err)
	}
	if closeCalls.Load() != 1 {
		t.Fatalf("same session closed %d times", closeCalls.Load())
	}
	if stats := pool.Stats(); stats.InFlightItems != 0 || stats.QueuedBytes != 0 {
		t.Fatalf("shutdown leaked reservations: %+v", stats)
	}
}
