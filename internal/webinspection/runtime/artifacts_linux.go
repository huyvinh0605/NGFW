//go:build linux

package runtime

import (
	"os"
	"path/filepath"
	"syscall"
)

// Verify every parent as well as the file: checking only a root-owned leaf
// would permit replacement through a writable ancestor. Symlinks and hardlink
// aliases are not immutable generation artifacts.
func trustedPath(name string) error {
	if !filepath.IsAbs(name) {
		return ErrArtifact
	}
	for current := filepath.Clean(name); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return ErrArtifact
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || (!info.IsDir() && !info.Mode().IsRegular()) || (info.Mode().IsRegular() && stat.Nlink != 1) {
			return ErrArtifact
		}
		if parent := filepath.Dir(current); parent == current {
			break
		}
	}
	return nil
}
