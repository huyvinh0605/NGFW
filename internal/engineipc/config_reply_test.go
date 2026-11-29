package engineipc

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
)

type delayedConfigReply struct {
	RuntimeService
	requests  atomic.Int32
	committed chan struct{}
	release   chan struct{}
}

func (s *delayedConfigReply) CommitConfig(ctx context.Context, c domain.Config, expected uint64, author, comment, id string) (domain.ConfigVersion, error) {
	request := s.requests.Add(1)
	v, err := s.RuntimeService.CommitConfig(ctx, c, expected, author, comment, id)
	if request == 1 {
		close(s.committed)
		select {
		case <-s.release:
		case <-ctx.Done():
		}
	}
	return v, err
}

func TestAppliedLostReplySameID(t *testing.T) {
	manager, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	applies := atomic.Int32{}
	adapter := engine.NewRuntimeServiceAdapter(nil, manager, func(context.Context, domain.Config) error { applies.Add(1); return nil })
	service := &delayedConfigReply{RuntimeService: adapter, committed: make(chan struct{}), release: make(chan struct{})}
	socket, stop := startRuntimeTestServer(t, service, nil)
	defer stop()
	defer close(service.release)
	client := NewRuntimeClient(socket)
	target := manager.Candidate()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, e := client.CommitConfig(ctx, target, 0, "test", "lost reply", "same-operation")
		first <- e
	}()
	select {
	case <-service.committed:
	case <-time.After(3 * time.Second):
		t.Fatal("configuration did not commit")
	}
	cancel()
	select {
	case err = <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("disconnected client remained blocked")
	}
	if applies.Load() != 1 || service.requests.Load() != 1 {
		t.Fatal("automatic resubmission after lost reply")
	}
	_, runningVersion, err := client.GetRunningConfig(context.Background())
	if err != nil || runningVersion.Version != 1 {
		t.Fatal("accepted Running lost with connection", runningVersion, err)
	}
	retry, err := client.CommitConfig(context.Background(), target, 0, "test", "lost reply", "same-operation")
	if err != nil || retry.Version != runningVersion.Version || applies.Load() != 1 || service.requests.Load() != 2 {
		t.Fatal("same operation ID applied twice", retry, err, applies.Load())
	}
}
