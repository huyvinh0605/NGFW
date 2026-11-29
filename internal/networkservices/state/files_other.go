//go:build !linux

package state

import "os"

// Local tests can exercise private file integrity on Windows. Native privileged
// provisioning remains Linux-only, and rootOnly secret reads fail closed.
func safeOwner(_ os.FileInfo, rootOnly bool) bool { return !rootOnly }
func safeDirectoryMode(os.FileInfo, bool) bool    { return true }
func safeFileMode(os.FileInfo) bool               { return true }
func syncDirectory(string) error                  { return nil }
