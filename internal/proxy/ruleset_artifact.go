package proxy

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
)

// rulesetSHA256 streams an installed regular rules file without retaining it in RAM.
// Capture its size and identity so a changing artifact cannot be accepted.
func rulesetSHA256(ctx context.Context, path string) ([32]byte, error) {
	var result [32]byte
	f, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 {
		return result, ErrGateRuntimeInvalid
	}
	h := sha256.New()
	remaining := before.Size()
	buffer := make([]byte, 64*1024)
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		n, err := f.Read(buffer[:min(int64(len(buffer)), remaining)])
		if n > 0 {
			_, _ = h.Write(buffer[:n])
			remaining -= int64(n)
		}
		if err != nil {
			return result, err
		}
		if n == 0 {
			return result, io.ErrNoProgress
		}
	}
	after, err := f.Stat()
	current, pathErr := os.Stat(path)
	if err != nil || pathErr != nil || !os.SameFile(before, current) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return result, ErrGateRuntimeInvalid
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}
