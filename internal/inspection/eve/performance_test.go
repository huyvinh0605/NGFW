package eve

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/kltngfw/ngfw/internal/inspection"
)

func eveCorpus(b *testing.B) [][]byte {
	b.Helper()
	dir := filepath.Join("..", "..", "..", "tests", "fixtures", "suricata")
	var corpus [][]byte
	for _, kind := range []string{"alert", "flow", "http", "tls", "stats"} {
		raw, err := os.ReadFile(filepath.Join(dir, kind+".jsonl"))
		if err != nil {
			b.Fatal(err)
		}
		corpus = append(corpus, bytes.TrimSpace(raw))
	}
	return corpus
}

func BenchmarkNormalizeEVE(b *testing.B) {
	corpus := eveCorpus(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		line := corpus[i%len(corpus)]
		position := inspection.SourcePosition{SensorID: "ids", SensorEpoch: "benchmark", FileGeneration: "eve",
			ByteStart: int64(i * 1024), ByteEnd: int64(i*1024 + len(line))}
		if _, err := ParseLineWithLimit(line, position, MaxNormalizedBytes); err != nil {
			b.Fatal(err)
		}
	}
}

type discardEVE struct{}

func (discardEVE) TrySubmit(inspection.Observation) bool { return true }

func BenchmarkReadEVEBatch(b *testing.B) {
	corpus := eveCorpus(b)
	const records = 64
	var input bytes.Buffer
	for index := 0; index < records; index++ {
		input.Write(corpus[index%len(corpus)])
		input.WriteByte('\n')
	}
	for _, checkpoint := range []string{"memory", "file"} {
		b.Run(checkpoint, func(b *testing.B) {
			dir := b.TempDir()
			path := filepath.Join(dir, "eve.json")
			if err := os.WriteFile(path, input.Bytes(), 0600); err != nil {
				b.Fatal(err)
			}
			source, err := os.Open(path)
			if err != nil {
				b.Fatal(err)
			}
			defer source.Close()
			var store CheckpointStore = &MemoryCheckpointStore{}
			if checkpoint == "file" {
				store = FileCheckpointStore{Path: filepath.Join(dir, "checkpoint")}
			}
			reader := NewReader(path, inspection.SourcePosition{SensorID: "ids", SensorEpoch: "benchmark"}, store)
			reader.LineBytes = MaxDefaultLineBytes
			reader.NormalizedBytes = MaxNormalizedBytes
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				offset := int64(0)
				if _, err := reader.consumeAvailable(source, "eve", &offset, int64(input.Len()), discardEVE{}); err != nil || offset != int64(input.Len()) {
					b.Fatalf("reader offset %d: %v", offset, err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(records*b.N), "ns/record")
		})
	}
}
