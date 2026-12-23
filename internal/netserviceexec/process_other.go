//go:build !linux

package netserviceexec

import (
	"os"
	"os/exec"
)

func privilegedOwner(os.FileInfo) bool { return false }
func configureProcess(*exec.Cmd)       {}
