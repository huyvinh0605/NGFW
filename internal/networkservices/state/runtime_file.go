package state

import (
	"errors"
	"os"
	"path/filepath"
)

// RuntimeFile publishes a secret-bearing daemon config to a fixed installer
// path. Only its component group may read it; the parent must not be writable
// by that group. The engine can use a supplementary group without CAP_CHOWN.
type RuntimeFile struct {
	Path    string
	GroupID int
}

func (r RuntimeFile) Publish(data []byte) error {
	if !filepath.IsAbs(r.Path) || r.GroupID <= 0 || len(data) == 0 || len(data) > MaxArtifactBytes {
		return errors.New("M5_FIELD_INVALID: runtime file")
	}
	parent := filepath.Dir(r.Path)
	// Provisioning belongs to the installer. Never mkdir an active directory
	// during activation, where a wrong owner/group would make secrets unreadable.
	if e := CheckPrivateTree(parent, true); e != nil {
		return e
	}
	if info, e := os.Lstat(r.Path); e == nil {
		if !info.Mode().IsRegular() || !runtimeFileSafe(info, r.GroupID) {
			return errors.New("M5_RESOURCE_CONFLICT: unsafe active file")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := os.CreateTemp(parent, ".publish-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = prepareRuntimeFile(f, r.GroupID); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(name, r.Path); e != nil {
		return e
	}
	return syncDirectory(parent)
}
