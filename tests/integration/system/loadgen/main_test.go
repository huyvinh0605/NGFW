//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

func plan() Plan {
	return Plan{SchemaVersion: 1, RunID: "contract-test", Workload: "FULL", Rate: 100, Seconds: 60, Seed: 20261201, TLSCA: "ca.crt", Target: "192.0.2.2:8443", Origin: "10.20.0.10", TimeoutMS: 2000, DropWaitMS: 500, MaxInFlight: 128}
}

func TestFrozenCorpusCountsAndMarkers(t *testing.T) {
	for _, workload := range []string{"FULL", "SCALE", "W1", "W2", "W3"} {
		p := plan()
		p.Workload = workload
		order, err := vector(workload)
		if err != nil {
			t.Fatal(err)
		}
		counts, markers := map[string]int{}, map[string]int{}
		for i := 0; i < 2000; i++ {
			class := order[i%100]
			f, err := fixture(p, i, counts[class], class)
			if err != nil {
				t.Fatal(err)
			}
			counts[class]++
			if f.Marker {
				markers[class]++
			}
			if f.ScheduledNS != int64(i)*10000000 {
				t.Fatal("arrival schedule changed")
			}
		}
		for class, n := range counts {
			if markers[class]*20 != n {
				t.Fatalf("%s %s markers %d/%d", workload, class, markers[class], n)
			}
		}
		if len(counts) != 6 && workload == "FULL" {
			t.Fatal("missing a routed/proxied class")
		}
		if workload == "FULL" && (counts["m4_get"] != 600 || counts["routed_tcp_ids"] != 400) {
			t.Fatal(counts)
		}
		if strings.HasPrefix(workload, "W") && len(counts) != 4 {
			t.Fatal("missing concurrent routed workloads")
		}
	}
}

func TestTupleBudgetNeverWrapsOrUsesOriginPort(t *testing.T) {
	p := plan()
	seen := map[string]bool{}
	for n := 0; n < 200000; n++ {
		f, err := fixture(p, n, n, "routed_tcp_ids")
		if err != nil {
			t.Fatal(err)
		}
		key := fmt.Sprintf("%s:%d", f.Source, f.SourcePort)
		if seen[key] {
			t.Fatal("tuple reused", key)
		}
		seen[key] = true
		if f.SourcePort >= 18000 && f.SourcePort < 19000 {
			t.Fatal("origin listener collision")
		}
	}
	if _, err := fixture(p, 200000, 200000, "routed_tcp_ids"); err == nil {
		t.Fatal("must reject exhausted tuple budget")
	}
}

func TestNonIdempotentBodyAndMarkerPlacement(t *testing.T) {
	p := plan()
	p.Seed = 0
	for _, class := range []string{"m4_json", "m4_upload"} {
		f, err := fixture(p, 0, 0, class)
		if err != nil {
			t.Fatal(err)
		}
		body := payload(f)
		if !f.Marker || !bytes.Contains(body[len(body)/2:], []byte("UNION SELECT")) || f.ExpectedOrigin != 0 {
			t.Fatal("marker/forbidden-origin contract")
		}
		if class == "m4_json" && !json.Valid(body) {
			t.Fatal("JSON workload must contain valid JSON")
		}
		clean, _ := fixture(p, 1, 1, class)
		if bytes.Contains(payload(clean), []byte("UNION SELECT")) || clean.BodySHA256 == f.BodySHA256 {
			t.Fatal("clean/marker corpus collision")
		}
	}
}

func TestRejectUnsafeOrUnboundedPlan(t *testing.T) {
	for _, bad := range []func(*Plan){func(p *Plan) { p.Rate = math.NaN() }, func(p *Plan) { p.Rate = math.Inf(1) }, func(p *Plan) { p.Workload = "unknown" }, func(p *Plan) { p.Origin = "192.168.100.1" }, func(p *Plan) { p.RunID = "../secret" }, func(p *Plan) { p.TimeoutMS = 5000 }} {
		p := plan()
		bad(&p)
		if validate(p) == nil {
			t.Fatal("invalid plan admitted")
		}
	}
	if err := validate(plan()); err != nil {
		t.Fatal(err)
	}
}
