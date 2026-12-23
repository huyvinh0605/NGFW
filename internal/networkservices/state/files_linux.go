//go:build linux

package state

import (
	"os"
	"syscall"
)

func safeOwner(info os.FileInfo, rootOnly bool) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return s.Uid == 0 || (!rootOnly && s.Uid == uint32(os.Geteuid()))
}
func safeDirectoryMode(info os.FileInfo, direct bool) bool {
	return info.Mode().Perm()&0022 == 0 || (!direct && info.Mode()&os.ModeSticky != 0)
}
func safeFileMode(info os.FileInfo) bool { return info.Mode().Perm()&0077 == 0 }
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
