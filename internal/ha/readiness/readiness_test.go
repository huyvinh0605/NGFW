package readiness

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const testBoot = "12345678-1234-1234-1234-123456789abc"

type fakeClock struct {
	wall time.Time
	now  int64
}

func (c *fakeClock) Now() time.Time    { return c.wall }
func (c *fakeClock) BoottimeNS() int64 { return c.now }

type memoryPublisher struct {
	raw    []byte
	writes int
	fail   bool
}

func (p *memoryPublisher) Publish(v []byte) error {
	if p.fail {
		return errors.New("disk failure")
	}
	p.raw = append([]byte{}, v...)
	p.writes++
	return nil
}
func TestReadinessUsesBootGenerationMonotonicAgeAndDependencies(t *testing.T) {
	r := ReadyRecord{Schema: 1, BootID: testBoot, Generation: 7, WrittenAt: time.Unix(100, 0), MonotonicNS: 1000, Ready: true, Dependencies: map[string]bool{"ENGINE": true, "M1": true, "FRR": true, "HAPROXY": false}}
	if e := EvaluateReadiness(r, testBoot, 1000+int64(MaxAge), 7, []string{"FRR"}); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ReadyRecord)
		boot   string
		now    int64
		g      ns.Generation
		deps   []string
	}{
		{"stale", nil, testBoot, 1001 + int64(MaxAge), 7, nil}, {"future", nil, testBoot, 999, 7, nil}, {"reboot", nil, "87654321-1234-1234-1234-123456789abc", 1000, 7, nil}, {"old-generation", nil, testBoot, 1000, 8, nil}, {"zero-generation", nil, testBoot, 1000, 0, nil},
		{"unhealthy", func(v *ReadyRecord) { v.Ready = false }, testBoot, 1000, 7, nil}, {"missing-m1", func(v *ReadyRecord) { delete(v.Dependencies, "M1") }, testBoot, 1000, 7, nil}, {"haproxy-down", nil, testBoot, 1000, 7, []string{"HAPROXY"}}, {"unknown-dependency", nil, testBoot, 1000, 7, []string{"API"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(r)
			v, _ := Decode(raw)
			if tc.mutate != nil {
				tc.mutate(&v)
			}
			if EvaluateReadiness(v, tc.boot, tc.now, tc.g, tc.deps) == nil {
				t.Fatal("invalid readiness accepted")
			}
		})
	}
}
func TestPublisherFencesInFlightOrUnacceptedGenerationAndInvalidatesOldReady(t *testing.T) {
	p := &memoryPublisher{}
	clock := &fakeClock{wall: time.Unix(100, 0), now: 1000}
	a := Authority{Generation: 7, Verified: true, Dependencies: map[string]bool{"ENGINE": true, "M1": true, "FRR": true}}
	calls := 0
	s, e := NewSink(Options{Clock: clock, BootID: func() (string, error) { calls++; return testBoot, nil }, Authority: func(context.Context) (Authority, error) { return a, nil }, Publisher: p})
	if e != nil {
		t.Fatal(e)
	}
	if calls != 0 || p.writes != 0 {
		t.Fatal("constructor IO")
	}
	if e = s.Publish(context.Background(), 7, true); e != nil {
		t.Fatal(e)
	}
	r, _ := Decode(p.raw)
	if !r.Ready {
		t.Fatal("ready not published")
	}
	a.InFlight = true
	if e = s.Publish(context.Background(), 7, true); e == nil {
		t.Fatal("activation not fenced")
	}
	r, _ = Decode(p.raw)
	if r.Ready {
		t.Fatal("stale true record retained")
	}
	a.InFlight = false
	if e = s.Publish(context.Background(), 8, true); e == nil {
		t.Fatal("unaccepted generation ready")
	}
	if e = s.Publish(context.Background(), 8, false); e != nil {
		t.Fatal("cannot invalidate target before it is accepted", e)
	}
	a.Generation = 8
	if e = s.Publish(context.Background(), 8, true); e != nil {
		t.Fatal(e)
	}
	r, _ = Decode(p.raw)
	a.Dependencies["FRR"] = false
	if !r.Dependencies["FRR"] {
		t.Fatal("authority map aliased")
	}
	p.fail = true
	if e = s.Publish(context.Background(), 8, false); e == nil {
		t.Fatal("failed persistence reported success")
	}
}
func TestReadinessDecoderRejectsMalformedOrAmbiguousRecord(t *testing.T) {
	r := ReadyRecord{Schema: 1, BootID: testBoot, Generation: 7, WrittenAt: time.Unix(100, 0), MonotonicNS: 1, Ready: true, Dependencies: map[string]bool{"ENGINE": true, "M1": true}}
	raw, _ := json.Marshal(r)
	if _, e := Decode(raw); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"null", "{}", string(raw) + "{}", strings.Replace(string(raw), `"ready":true`, `"ready":false,"ready":true`, 1), strings.Replace(string(raw), `"ENGINE":true`, `"ENGINE":false,"ENGINE":true`, 1), strings.Replace(string(raw), `"schema":1`, `"schema":1,"foreign":true`, 1), strings.Repeat(" ", MaxBytes+1)} {
		if _, e := Decode([]byte(v)); e == nil {
			t.Fatal("invalid record accepted", v[:min(len(v), 80)])
		}
	}
}
