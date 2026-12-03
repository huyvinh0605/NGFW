package session

import (
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func BenchmarkM2SessionQuery(b *testing.B) {
	for _, size := range []int{1000, 10000, 50000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			store := populateBenchmarkStore(b, size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				page := store.Query(SessionFilter{}, Page{Number: 1, Size: 100})
				if page.Total != size {
					b.Fatal(page.Total)
				}
			}
		})
	}
}

func populateBenchmarkStore(b *testing.B, size int) *RuntimeStore {
	store := NewRuntimeStore(RuntimeLimits{MaxSessions: size})
	now := time.Now().UTC()
	for i := 0; i < size; i++ {
		record := testRecord()
		record.Identity.ID = uint32(i + 1)
		record.Identity.KernelStart = uint64(i + 1)
		record.OriginalTuple.SrcIP = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		record.Identity.Original = record.OriginalTuple
		reply := record.OriginalTuple.Reverse()
		record.ReplyTuple = &reply
		if _, _, err := store.Apply(record, now); err != nil {
			b.Fatal(err)
		}
	}
	return store
}

func BenchmarkM2SessionHeap(b *testing.B) {
	for _, size := range []int{10000, 50000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				store := populateBenchmarkStore(b, size)
				runtime.GC()
				runtime.ReadMemStats(&after)
				runtime.KeepAlive(store)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/float64(size), "heap-B/session")
			}
		})
	}
}
