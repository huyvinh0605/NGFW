//go:build linux

package haproxy

import (
	"context"
	"errors"
	"io"
	"os"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func installedListeners(ctx context.Context) ([]listener, error) {
	var all []listener
	for _, name := range []struct {
		path string
		size int
	}{{"/proc/net/tcp", 4}, {"/proc/net/tcp6", 16}} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.Open(name.path)
		if name.size == 16 && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, backendError("LISTENERS", ns.ErrUnavailable, err)
		}
		const limit = 2 << 20
		raw, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil || len(raw) > limit {
			return nil, backendError("LISTENERS", ns.ErrUnavailable, err)
		}
		listeners, err := decodeListeners(raw, name.size)
		if err != nil {
			return nil, err
		}
		all = append(all, listeners...)
	}
	return all, ctx.Err()
}
