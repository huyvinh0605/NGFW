//go:build linux

package readiness

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

func BootID() (string, error) {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(raw)), e
}
func ReadRecord(path string) (ReadyRecord, error) {
	var empty ReadyRecord
	if !filepath.IsAbs(path) {
		return empty, errors.New("invalid readiness path")
	}
	if e := state.CheckPrivateTree(filepath.Dir(path), true); e != nil {
		return empty, e
	}
	// Validate the descriptor we actually read. A healthy atomic heartbeat may
	// replace the pathname between Lstat and Open; comparing those two inodes
	// would spuriously fail the helper and put VRRP into FAULT (fall=1).
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return empty, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return empty, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0640 || info.Size() > MaxBytes {
		return empty, errors.New("unsafe readiness file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if e != nil {
		return empty, e
	}
	return Decode(raw)
}
