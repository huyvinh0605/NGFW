package haproxy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativeJSONFixtureAndStrictFailureCases(t *testing.T) {
	info, e := os.ReadFile("testdata/info.json")
	if e != nil {
		t.Fatal(e)
	}
	stats, e := os.ReadFile("testdata/stats.json")
	if e != nil {
		t.Fatal(e)
	}
	o, e := DecodeRuntime(runtimeSchema, info, stats)
	if e != nil || len(o.Rows) != 3 || o.Info.Version != "2.8.30-0ubuntu0.24.04.2" || o.Rows[1].State != "DOWN" {
		t.Fatal(o, e)
	}
	for _, tt := range []struct{ schema, info, stats []byte }{
		{runtimeSchema, []byte(`[]`), stats}, {runtimeSchema, info, []byte(`[]`)}, {[]byte(`{}`), info, stats},
		{runtimeSchema, []byte(strings.Replace(string(info), `"name":"Pid"`, `"name":"Unknown"`, 1)), stats},
		{runtimeSchema, info, []byte(strings.Replace(string(stats), `"name":"scur"`, `"name":"other"`, 1))},
		{runtimeSchema, info, []byte(strings.Replace(string(stats), `"value":0`, `"value":-1`, 1))},
	} {
		if _, e := DecodeRuntime(tt.schema, tt.info, tt.stats); e == nil {
			t.Fatal("malformed runtime accepted")
		}
	}
	var fields []runtimeField
	if json.Unmarshal(info, &fields) != nil {
		t.Fatal("fixture")
	}
	fields = append(fields, fields[0])
	dup, _ := json.Marshal(fields)
	if _, e := DecodeInfo(dup); e == nil {
		t.Fatal("duplicate required field accepted")
	}
}
func TestStatusRejectsForeignMissingAndWrongGeneration(t *testing.T) {
	c := fixture()
	now := time.Now()
	o := observation(c, 2, false)
	s, e := MapStatus(c, 2, o, now)
	if e != nil || len(s.Servers) != 3 || !s.Subsystem.Operational {
		t.Fatal(s, e)
	}
	for _, mutate := range []func(*Observation){func(o *Observation) { o.Info.Description = marker(c, 1) }, func(o *Observation) { o.Info.Stopping = true }, func(o *Observation) { o.Rows = o.Rows[1:] }, func(o *Observation) { o.Rows = append(o.Rows, o.Rows[0]) }, func(o *Observation) { o.Rows[0].Proxy = "foreign" }} {
		o := observation(c, 2, false)
		mutate(&o)
		if _, e := MapStatus(c, 2, o, now); e == nil {
			t.Fatal("foreign/incomplete generation accepted")
		}
	}
}
