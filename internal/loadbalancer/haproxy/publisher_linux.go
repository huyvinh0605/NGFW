//go:build linux

package haproxy

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func readPublished(path string, gid int) ([]byte, error) {
	if !filepath.IsAbs(path) || gid <= 0 {
		return nil, errors.New("M5_FIELD_INVALID: published path")
	}
	if e := state.CheckPrivateTree(filepath.Dir(path), true); e != nil {
		return nil, e
	}
	i, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || !i.Mode().IsRegular() || s.Uid != 0 || s.Gid != uint32(gid) || i.Mode().Perm() != 0640 || i.Size() > state.MaxArtifactBytes {
		return nil, errors.New("M5_RESOURCE_CONFLICT: published file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	a, e := f.Stat()
	if e != nil || !os.SameFile(i, a) {
		return nil, errors.New("M5_RESOURCE_CONFLICT: published file replaced")
	}
	raw, e := io.ReadAll(io.LimitReader(f, state.MaxArtifactBytes+1))
	if e != nil || len(raw) > state.MaxArtifactBytes {
		return nil, errors.New("M5_OUTPUT_LIMIT: published file")
	}
	return raw, nil
}
