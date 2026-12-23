//go:build linux

package state

import (
	"os"
	"syscall"
)

func runtimeFileSafe(i os.FileInfo, gid int) bool {
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0 && s.Gid == uint32(gid) && i.Mode().Perm() == 0640
}
func prepareRuntimeFile(f *os.File, gid int) error {
	if e := f.Chown(-1, gid); e != nil {
		return e
	}
	return f.Chmod(0640)
}
