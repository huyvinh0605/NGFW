package requestpcap

import (
	"github.com/kltngfw/ngfw/internal/inspection"
	"testing"
)

var benchmarkCapture []byte

func BenchmarkBuildCapture(b *testing.B) {
	for _, size := range []struct {
		name  string
		bytes int
	}{{"JSON2KiB", 2 << 10}, {"Upload48KiB", 48 << 10}} {
		b.Run(size.name, func(b *testing.B) {
			request := inspection.GateHTTPRequest{Method: "POST", Host: "benchmark.example.test", Path: "/checkout", Body: make([]byte, size.bytes)}
			b.ReportAllocs()
			b.SetBytes(int64(size.bytes))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				capture, err := Build(request, uint32(i+1))
				if err != nil {
					b.Fatal(err)
				}
				benchmarkCapture = capture
			}
		})
	}
}
