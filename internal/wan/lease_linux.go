//go:build linux

package wan

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ProcSysctl accesses only the fixed procfs sysctl subtree. It never invokes a
// shell, edits persistent sysctl configuration, or grants extra capabilities.
type ProcSysctl struct{}

func openSysctl(key string, write bool) (*os.File, error) {
	if !validSysctlKey(key, write) {
		return nil, wanError("SYSCTL", "M5_FIELD_INVALID")
	}
	flags := syscall.O_RDONLY
	if write {
		flags = syscall.O_WRONLY
	}
	fd, e := syscall.Open("/proc/sys/"+key, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), key), nil
}

func (ProcSysctl) Read(ctx context.Context, key string) (string, error) {
	if e := ctx.Err(); e != nil {
		return "", e
	}
	f, e := openSysctl(key, false)
	if e != nil {
		return "", e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 32))
	if e != nil {
		return "", e
	}
	v := strings.TrimSpace(string(raw))
	if !validSysctlValue(key, v) {
		return "", wanError("SYSCTL", "M5_CAPABILITY_UNSUPPORTED")
	}
	return v, ctx.Err()
}

func (ProcSysctl) Write(ctx context.Context, key, v string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !validSysctlValue(key, v) {
		return wanError("SYSCTL", "M5_FIELD_INVALID")
	}
	f, e := openSysctl(key, true)
	if e != nil {
		return e
	}
	defer f.Close()
	n, e := io.WriteString(f, v+"\n")
	if e == nil && n != len(v)+1 {
		e = io.ErrShortWrite
	}
	if e != nil {
		return e
	}
	return ctx.Err()
}

func removeLeaseJournal(path string) error {
	if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
