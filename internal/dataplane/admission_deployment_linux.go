//go:build linux

package dataplane

import (
	"errors"
	"os"
	"syscall"
)

func checkAdmissionFileOwner(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("Admission deployment requires root-owned files/directories without group or other write permission")
	}
	return nil
}
