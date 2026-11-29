package keepalived

import (
	"bytes"
	"strings"
	"testing"
)

func TestEventFramerKeepsBoundedSplitRecordsAndRejectsOverflowSuffix(t *testing.T) {
	line := []byte("INSTANCE \"ngfw_vrrp_ha1\" MASTER 100\n")
	for split := 0; split < len(line); split++ {
		var f eventFramer
		first := f.feed(line[:split])
		second := f.feed(line[split:])
		if len(first.Events) != 0 || len(second.Events) != 1 || second.Events[0].State != "MASTER" {
			t.Fatal(split, first, second)
		}
	}
	var f eventFramer
	_ = f.feed(bytes.Repeat([]byte("x"), maxEventBytes))
	// A valid-looking suffix belongs to the overlong line and must be dropped.
	got := f.feed(append(append([]byte("x"), line...), line...))
	if !got.Overflow || got.Invalid != 1 || len(got.Events) != 1 {
		t.Fatal(got)
	}
	if f.used != 0 || f.discard {
		t.Fatal("framer did not recover at newline")
	}
	got = f.feed([]byte("junk\n" + strings.TrimSuffix(string(line), "\n") + "\r\n"))
	if got.Invalid != 2 || len(got.Events) != 0 {
		t.Fatal("malformed line accepted", got)
	}
}
func TestEventFramerLimitsBatchAndRetainedPartialLine(t *testing.T) {
	var f eventFramer
	// A small legal record allows more than 128 records in one bounded read.
	line := []byte("GROUP \"ngfw_sync_a\" FAULT 0\n")
	raw := bytes.Repeat(line, maxBatchEvents+1)
	if len(raw) > eventReadBytes {
		t.Fatal("invalid test fixture")
	}
	got := f.feed(raw)
	if len(got.Events) != maxBatchEvents || !got.Overflow {
		t.Fatal(got)
	}
	got = f.feed(bytes.Repeat([]byte("z"), eventReadBytes+1))
	if !got.Overflow || f.used != 0 || !f.discard {
		t.Fatal("unbounded read retained")
	}
	got = f.feed(append([]byte("\n"), line...))
	if got.Invalid != 1 || len(got.Events) != 1 {
		t.Fatal(got)
	}
}
