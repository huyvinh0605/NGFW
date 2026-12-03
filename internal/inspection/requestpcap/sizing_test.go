package requestpcap

import (
	"github.com/kltngfw/ngfw/internal/inspection"
	"testing"
)

func TestSizingAcrossSegmentsAndMaximumBody(t *testing.T) {
	for _, size := range []int{0, 1, 1199, 1200, 1201, 64 << 10, 4 << 20} {
		request := inspection.GateHTTPRequest{Method: "POST", Host: "example.test", Path: "/sizing", Body: make([]byte, size)}
		measured, err := Measure(request)
		if err != nil {
			t.Fatal(err)
		}
		capture, err := Build(request, 1)
		if err != nil || len(capture) != measured.CaptureBytes || cap(capture) != measured.CaptureBytes {
			t.Fatalf("size=%d: measured=%+v len=%d err=%v", size, measured, len(capture), err)
		}
		parseCapture(t, capture, 1)
	}
}

func TestLargeRequestNeverExceedsAdvertisedReceiveWindow(t *testing.T) {
	request := inspection.GateHTTPRequest{Method: "POST", Host: "example.test", Path: "/upload", Body: make([]byte, 256<<10)}
	capture, err := Build(request, 1)
	if err != nil {
		t.Fatal(err)
	}
	ack := clientSequence + 1
	for _, packet := range parseCapture(t, capture, 1) {
		if packet.sourcePort == 80 {
			ack = packet.ack
		}
		if packet.sourcePort == flowPort(1) && len(packet.body) > 0 && packet.seq+uint32(len(packet.body))-ack > 64240 {
			t.Fatal("synthetic sender exceeded TCP receive window")
		}
	}
}
