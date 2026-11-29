package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

func deltaSession(id string, revision, bytes uint64) domain.RuntimeSession {
	return domain.RuntimeSession{SessionID: id, Revision: revision, State: domain.SessionEstablished, BytesOriginal: bytes}
}

func TestSessionUpdatesAreSparseLinkedAndExpireAtTenSeconds(t *testing.T) {
	s := newSessionUpdateStore()
	now := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	value := deltaSession("sess-one", 1, 1000)
	page, err := s.Read(value, 0, now)
	if err != nil || len(page.Items) != 0 || page.SessionID != value.SessionID {
		t.Fatalf("initial watch: %+v %v", page, err)
	}
	value.Revision++
	value.BytesOriginal = 2000
	s.Observe(value, now.Add(time.Second))
	page, _ = s.Read(value, 0, now.Add(2*time.Second))
	if len(page.Items) != 1 || len(page.Items[0].Changes) != 1 || page.Items[0].Changes["bytes_original"] != "2000" {
		t.Fatalf("not a sparse new-value patch: %+v", page)
	}
	encoded, _ := json.Marshal(page.Items)
	for _, unwanted := range []string{"session_id", "original_tuple", "policy_id", "event_id", "1000"} {
		if strings.Contains(string(encoded), unwanted) {
			t.Fatalf("copied unchanged data: %s", encoded)
		}
	}
	// Read results cannot mutate the retained cache.
	page.Items[0].Changes["bytes_original"] = "bad"
	page, _ = s.Read(value, 0, now.Add(3*time.Second))
	if page.Items[0].Changes["bytes_original"] != "2000" {
		t.Fatal("response aliases retained changes")
	}
	page, _ = s.Read(value, 0, now.Add(11*time.Second))
	if len(page.Items) != 0 || page.ExpiredCount != 1 || s.bytes != 0 {
		t.Fatalf("TTL boundary retained data: %+v bytes=%d", page, s.bytes)
	}
}

func TestSessionUpdatesCoalesceAndRejectStaleRevisions(t *testing.T) {
	s := newSessionUpdateStore()
	now := time.Now().UTC()
	value := deltaSession("s", 1, 1000)
	s.Read(value, 0, now)
	for n := uint64(2); n <= 500; n++ {
		value.Revision = n
		value.BytesOriginal = n * 1000
		s.Observe(value, now.Add(100*time.Millisecond+time.Duration(n)*time.Microsecond))
	}
	page, _ := s.Read(value, 0, now.Add(2*time.Second))
	if len(page.Items) != 2 || page.Items[1].Changes["bytes_original"] != "500000" {
		t.Fatalf("burst was not coalesced: %+v", page.Items)
	}
	s.Observe(deltaSession("s", 2, 1), now.Add(3*time.Second))
	unchanged, _ := s.Read(value, page.NextSequence, now.Add(3*time.Second))
	if len(unchanged.Items) != 0 {
		t.Fatalf("stale or unchanged samples emitted patches: %+v", unchanged)
	}
	s.Observe(deltaSession("unwatched", 1, 1), now)
	if len(s.buckets) != 1 {
		t.Fatal("unwatched session allocated a bucket")
	}
}

func TestSessionUpdatesBoundWatchesAndPayloadBytesAndExpireIdleGroups(t *testing.T) {
	s := newSessionUpdateStore()
	now := time.Now().UTC()
	values := make([]domain.RuntimeSession, maxSessionWatches)
	for i := range values {
		values[i] = deltaSession(fmt.Sprint(i), 1, 0)
		s.Read(values[i], 0, now)
	}
	if _, err := s.Read(deltaSession("extra", 1, 0), 0, now); !errors.Is(err, domain.ErrSessionWatchCapacity) {
		t.Fatalf("watch limit: %v", err)
	}
	for sec := 1; sec <= 9; sec++ {
		for i := range values {
			v := &values[i]
			v.Revision++
			v.BytesOriginal = uint64(sec)
			v.MatchedPolicyID = strings.Repeat(string(rune('a'+sec)), 1024)
			v.Inspection = &domain.SessionInspection{Application: domain.ApplicationIdentity{Name: strings.Repeat(string(rune('a'+sec)), 1024)}}
			large := strings.Repeat(string(rune('a'+sec)), 1024)
			v.State = domain.SessionState(large)
			v.ConnectionType = domain.ConnectionType(large)
			v.Decision = domain.Decision(large)
			v.CacheState = domain.CacheState(large)
			v.Inspection.State = domain.InspectionState(large)
			v.Inspection.Mode = domain.InspectionMode(large)
			s.Observe(*v, now.Add(time.Duration(sec)*time.Second))
			if s.bytes > maxSessionUpdateBytes || len(s.buckets[v.SessionID].items) > maxUpdatesPerSession {
				t.Fatal("update cache exceeded bounds")
			}
		}
	}
	evictions := uint64(0)
	for _, b := range s.buckets {
		evictions += b.evicted
		for _, ev := range b.items {
			for _, value := range ev.Changes {
				if len(value) > 128 {
					t.Fatal("unbounded field value")
				}
			}
		}
	}
	if evictions == 0 {
		t.Fatal("test did not exercise the payload budget")
	}
	if ids := s.Active(now.Add(sessionWatchLease)); len(ids) != 0 || len(s.buckets) != 0 || s.bytes != 0 {
		t.Fatalf("idle watches retained: ids=%d bytes=%d", len(ids), s.bytes)
	}
}

func TestSessionUpdateLeaseResetAndNormalNotificationsRemainIndependent(t *testing.T) {
	s := newSessionUpdateStore()
	now := time.Now().UTC()
	v := deltaSession("s", 1, 0)
	first, _ := s.Read(v, 0, now)
	v.Revision++
	v.BytesOriginal = 1
	s.Observe(v, now.Add(time.Second))
	next, _ := s.Read(v, 1, now.Add(16*time.Second))
	if next.StreamID == first.StreamID || !next.Gap || len(next.Items) != 0 {
		t.Fatalf("idle stream did not reset: %+v", next)
	}
	r := trackingRuntime(t, nil)
	record := trackingRecord("192.168.100.254", "192.168.100.1", 22, 77)
	r.applyRecord(record, now, "NEW", true)
	current := r.Store.List()[0]
	page, err := (&RuntimeServiceAdapter{Runtime: r}).ReadSessionUpdates(context.Background(), current.SessionID, 0)
	if err != nil || page.SessionID != current.SessionID {
		t.Fatalf("watch failed: %+v %v", page, err)
	}
	_, _, head := r.Events.Read(0, 200)
	current.Revision++
	current.BytesOriginal = 2000
	r.sessionUpdates.Observe(current, now.Add(time.Second))
	_, _, after := r.Events.Read(0, 200)
	if head != after {
		t.Fatal("sparse updates entered global event buffer")
	}
}

func TestSessionDeltaConcurrentReadersAndSampler(t *testing.T) {
	s := newSessionUpdateStore()
	now := time.Now().UTC()
	s.Read(deltaSession("shared", 1, 0), 0, now)
	var revision atomic.Uint64
	revision.Store(1)
	var workers sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for n := 0; n < 200; n++ {
				rev := revision.Add(1)
				v := deltaSession("shared", rev, rev*1000)
				s.Observe(v, time.Now().UTC())
				page, err := s.Read(v, 0, time.Now().UTC())
				if err != nil {
					t.Error(err)
					return
				}
				for _, ev := range page.Items {
					ev.Changes["bytes_original"] = "caller-only"
				}
			}
		}()
	}
	workers.Wait()
	page, err := s.Read(deltaSession("shared", revision.Load(), revision.Load()*1000), 0, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range page.Items {
		if ev.Changes["bytes_original"] == "caller-only" {
			t.Fatal("reader changed shared cache")
		}
	}
}
