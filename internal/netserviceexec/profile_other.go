//go:build !linux

package netserviceexec

import "os"

func protectedFileOwner(os.FileInfo) bool { return false }
