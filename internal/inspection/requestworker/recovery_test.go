package requestworker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/requestpcap"
)

func TestCancelledWorkerRecoversWithoutRetiringHealthyWorker(t *testing.T) {
	config := poolConfig(t)
	config.WorkerCount = 2
	config.RestartMin, config.RestartMax = time.Millisecond, 10*time.Millisecond
	startedA, startedB, releaseB := make(chan int, 1), make(chan int, 1), make(chan struct{})
	var calls [2]atomic.Int32
	var closes [2]atomic.Int32
	var lock sync.Mutex
	assignments := map[string]int{}
	factory := func(_ context.Context, id int) (Session, error) {
		epoch := calls[id].Add(1)
		return &fakeSession{
			close: func() { closes[id].Add(1) },
			run: func(ctx context.Context, path, _ string) ([]byte, error) {
				lock.Lock()
				assignments[path] = id
				n := len(assignments)
				lock.Unlock()
				if n == 1 {
					startedA <- id
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if n == 2 {
					startedB <- id
					select {
					case <-releaseB:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				if epoch < 1 {
					t.Error("invalid epoch")
				}
				return []byte("{\"event_type\":\"flow\"}\n"), nil
			},
		}, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := make(chan error, 1)
	go func() { _, e := pool.Inspect(ctx, "A", sampleRequest()); a <- e }()
	var idA int
	select {
	case idA = <-startedA:
	case <-time.After(time.Second):
		t.Fatal("A not submitted")
	}
	b := make(chan error, 1)
	go func() { _, e := pool.Inspect(context.Background(), "B", sampleRequest()); b <- e }()
	var idB int
	select {
	case idB = <-startedB:
	case <-time.After(time.Second):
		t.Fatal("B not submitted")
	}
	if idA == idB {
		t.Fatal("two jobs shared a worker")
	}
	cancel()
	if err := <-a; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	waitStats(t, pool, func(s Stats) bool { return s.Restarts == 1 && s.WorkersReady == 2 })
	if closes[idB].Load() != 0 || calls[idB].Load() != 1 {
		t.Fatal("healthy worker was retired")
	}
	// B still occupies its original slot, forcing C onto the replacement.
	c, err := pool.Inspect(context.Background(), "C", sampleRequest())
	if err != nil || c.WorkerID != idA || c.WorkerEpoch != 2 {
		t.Fatalf("replacement did not handle C: %+v %v", c, err)
	}
	close(releaseB)
	if err := <-b; err != nil {
		t.Fatal(err)
	}
	waitStats(t, pool, func(s Stats) bool { return s.InFlightItems == 0 && s.QueuedBytes == 0 && s.BuilderBytes == 0 })
}

func TestDelayedTerminalEVEKeepsWorkerUntilOutputIsComplete(t *testing.T) {
	config := poolConfig(t)
	config.RulesetID = "m4-builtin-v1"
	factory := func(context.Context, int) (Session, error) {
		return &fakeSession{run: func(ctx context.Context, path, out string) ([]byte, error) {
			tuple := requestpcap.SyntheticTuple(1)
			record := map[string]any{"event_type": "flow", "src_ip": tuple.ClientIP.String(), "dest_ip": tuple.ServerIP.String(), "src_port": tuple.ClientPort, "dest_port": tuple.ServerPort, "proto": "TCP", "pcap_filename": path, "flow": map[string]string{"state": "closed"}}
			data, _ := json.Marshal(record)
			data = append(data, '\n')
			initial := []byte("{\"event_type\":\"http\"}\n")
			if err := os.WriteFile(filepath.Join(out, "eve.json"), initial, 0600); err != nil {
				return nil, err
			}
			go func() {
				select {
				case <-ctx.Done():
				case <-time.After(20 * time.Millisecond):
					// Suricata appends to EVE; truncating/replacing the file can
					// create an unrelated malformed snapshot during concurrent reads.
					file, err := os.OpenFile(filepath.Join(out, "eve.json"), os.O_WRONLY|os.O_APPEND, 0600)
					if err == nil {
						_, _ = file.Write(data)
						_ = file.Close()
					}
				}
			}()
			return initial, nil
		}}, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	result, err := pool.Inspect(context.Background(), "late-output", sampleRequest())
	if err != nil || result.Inspection == nil || !result.Inspection.Completed || pool.Stats().Restarts != 0 {
		t.Fatalf("late terminal output was lost: %+v %v", result, err)
	}
}

func TestCaptureAdmissionRejectsBeforeBuildAndReturnsReservations(t *testing.T) {
	config := poolConfig(t)
	factory := func(context.Context, int) (Session, error) {
		return &fakeSession{run: func(context.Context, string, string) ([]byte, error) { return []byte("x"), nil }}, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	request := sampleRequest()
	request.Body = make([]byte, 64<<10)
	if _, err := pool.Inspect(context.Background(), "too-large", request); !errors.Is(err, ErrQueueFull) {
		t.Fatal(err)
	}
	stats := pool.Stats()
	if stats.Builds != 0 || stats.QueuedBytes != 0 || stats.BuilderBytes != 0 || stats.InFlightItems != 0 {
		t.Fatalf("rejected job allocated a capture: %+v", stats)
	}
	if _, err := pool.Inspect(context.Background(), "small", sampleRequest()); err != nil {
		t.Fatal(err)
	}
	stats = pool.Stats()
	if stats.Builds != 1 || stats.QueuedBytes != 0 || stats.BuilderBytes != 0 {
		t.Fatal(stats)
	}
}

func TestTransientBuilderContentionWaitsWithinTheRequestDeadline(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		config := poolConfig(t)
		pool, err := New(context.Background(), config, func(context.Context, int) (Session, error) {
			return &fakeSession{run: func(context.Context, string, string) ([]byte, error) { return []byte("x"), nil }}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		pool.builders <- struct{}{} // A concurrent builder temporarily owns the only slot.
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := pool.Inspect(ctx, "contended", sampleRequest()); done <- err }()
		var early error
		select {
		case early = <-done:
		case <-time.After(20 * time.Millisecond):
		}
		if cancelled {
			cancel()
		}
		<-pool.builders
		if early != nil {
			cancel()
			pool.Close()
			t.Fatalf("transient builder contention was rejected: %v", early)
		}
		result := <-done
		cancel()
		if !cancelled && result != nil || cancelled && !errors.Is(result, context.Canceled) {
			pool.Close()
			t.Fatalf("cancelled=%v result=%v", cancelled, result)
		}
		if stats := pool.Stats(); stats.BuilderBytes != 0 || stats.QueuedBytes != 0 || stats.InFlightItems != 0 {
			pool.Close()
			t.Fatal(stats)
		}
		pool.Close()
	}
}

func TestRecoveryBackoffStopsAndCannotPublishAfterClose(t *testing.T) {
	config := poolConfig(t)
	config.RestartMin, config.RestartMax = 5*time.Millisecond, 20*time.Millisecond
	var calls atomic.Int32
	factory := func(ctx context.Context, id int) (Session, error) {
		if calls.Add(1) > 1 {
			return nil, errors.New("factory unavailable")
		}
		return &fakeSession{run: func(context.Context, string, string) ([]byte, error) { return nil, ErrUnavailable }}, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pool.Inspect(context.Background(), "fail", inspection.GateHTTPRequest{Method: "GET", Host: "example.test", Path: "/"})
	time.Sleep(70 * time.Millisecond)
	pool.Close()
	atClose := calls.Load()
	if atClose < 3 || atClose > 10 {
		t.Fatalf("unbounded or absent backoff: calls=%d", atClose)
	}
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != atClose || pool.Stats().WorkersReady != 0 {
		t.Fatal("recovery continued after shutdown")
	}
}

type healthControlledSession struct {
	*fakeSession
	healthy atomic.Bool
}

type valueSession struct{ state []byte }

func (valueSession) Run(context.Context, string, string) ([]byte, error) { return nil, ErrUnavailable }
func (valueSession) Close() error                                        { return nil }

func TestRetirementDoesNotRequireComparableSessionImplementations(t *testing.T) {
	pool, err := New(context.Background(), poolConfig(t), func(context.Context, int) (Session, error) { return valueSession{state: []byte{1}}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Inspect(context.Background(), "failure", sampleRequest()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

func (session *healthControlledSession) Ready() bool { return session.healthy.Load() }

func TestUnsubmittedJobIsRescheduledAfterIdleWorkerDeath(t *testing.T) {
	config := poolConfig(t)
	config.WorkerCount = 2
	config.RestartMin, config.RestartMax = 5*time.Millisecond, 20*time.Millisecond
	var sessions [2]*healthControlledSession
	var calls [2]atomic.Int32
	started := make(chan int, 1)
	release := make(chan struct{})
	var first atomic.Bool
	factory := func(_ context.Context, id int) (Session, error) {
		if calls[id].Add(1) > 1 {
			return nil, errors.New("replacement deliberately unavailable")
		}
		session := &healthControlledSession{}
		session.healthy.Store(true)
		session.fakeSession = &fakeSession{run: func(ctx context.Context, _, _ string) ([]byte, error) {
			if first.CompareAndSwap(false, true) {
				started <- id
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return []byte("complete"), nil
		}}
		sessions[id] = session
		return session, nil
	}
	pool, err := New(context.Background(), config, factory)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	b := make(chan error, 1)
	go func() { _, err := pool.Inspect(context.Background(), "busy", sampleRequest()); b <- err }()
	var healthy int
	select {
	case healthy = <-started:
	case <-time.After(time.Second):
		t.Fatal("healthy worker did not start")
	}
	sessions[1-healthy].healthy.Store(false)
	c := make(chan outcome, 1)
	go func() {
		result, err := pool.Inspect(context.Background(), "unsubmitted", sampleRequest())
		c <- outcome{result: result, err: err}
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-b; err != nil {
		t.Fatal(err)
	}
	result := <-c
	if result.err != nil || result.result.WorkerID != healthy {
		t.Fatalf("idle failure rejected or misrouted an unsubmitted job: %+v", result)
	}
}
