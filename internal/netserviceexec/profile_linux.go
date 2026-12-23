//go:build linux

package netserviceexec

import (
	"os"
	"syscall"
)

func protectedFileOwner(i os.FileInfo) bool {
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0
}
