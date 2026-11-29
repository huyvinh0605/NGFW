// Package state stores M5 artifacts and crash-recovery records. Constructors
// perform no IO; disabled M5 therefore does not create a state directory.
package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const MaxArtifactBytes = 2 << 20

var artifactName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var artifactPath = regexp.MustCompile(`^[a-f0-9]{64}\.[a-z][a-z0-9_-]{0,31}$`)

type ArtifactStore struct {
	Root string
	mu   sync.Mutex
}

func NewArtifactStore(root string) (*ArtifactStore, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) == filepath.VolumeName(root)+string(os.PathSeparator) {
		return nil, errors.New("M5_FIELD_INVALID: artifact root")
	}
	return &ArtifactStore{Root: filepath.Clean(root)}, nil
}
func Digest(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }

func (s *ArtifactStore) Put(name string, data []byte) (ns.ArtifactRef, error) {
	if !artifactName.MatchString(name) || len(data) > MaxArtifactBytes {
		return ns.ArtifactRef{}, errors.New("M5_FIELD_INVALID: artifact")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := os.MkdirAll(s.Root, 0700); e != nil {
		return ns.ArtifactRef{}, e
	}
	if e := CheckPrivateTree(s.Root, false); e != nil {
		return ns.ArtifactRef{}, e
	}
	ref := ns.ArtifactRef{RelativePath: Digest(data) + "." + name, SHA256: Digest(data), Size: int64(len(data))}
	if old, e := s.Read(ref); e == nil {
		if !bytes.Equal(data, old) {
			return ns.ArtifactRef{}, errors.New("M5_RESOURCE_CONFLICT: artifact collision")
		}
		return ref, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return ns.ArtifactRef{}, e
	}
	files, e := os.ReadDir(s.Root)
	if e != nil {
		return ns.ArtifactRef{}, e
	}
	if len(files) >= 128 {
		return ns.ArtifactRef{}, errors.New("M5_RESOURCE_CONFLICT: artifact retention limit; explicit garbage collection required")
	}
	f, e := os.CreateTemp(s.Root, ".stage-")
	if e != nil {
		return ns.ArtifactRef{}, e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(data); e != nil {
		f.Close()
		return ns.ArtifactRef{}, e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return ns.ArtifactRef{}, e
	}
	if e = f.Close(); e != nil {
		return ns.ArtifactRef{}, e
	}
	// Link is atomic and cannot overwrite an existing immutable artifact.
	if e = os.Link(tmp, filepath.Join(s.Root, ref.RelativePath)); e != nil {
		if _, readErr := s.Read(ref); readErr != nil {
			return ns.ArtifactRef{}, e
		}
	}
	if e = syncDirectory(s.Root); e != nil {
		return ns.ArtifactRef{}, e
	}
	return ref, nil
}
func (s *ArtifactStore) Path(ref ns.ArtifactRef) (string, error) {
	if !artifactPath.MatchString(ref.RelativePath) || !strings.HasPrefix(ref.RelativePath, ref.SHA256+".") || len(ref.SHA256) != 64 || ref.Size < 0 || ref.Size > MaxArtifactBytes {
		return "", errors.New("M5_FIELD_INVALID: artifact reference")
	}
	return filepath.Join(s.Root, ref.RelativePath), nil
}
func (s *ArtifactStore) Read(ref ns.ArtifactRef) ([]byte, error) {
	path, e := s.Path(ref)
	if e != nil {
		return nil, e
	}
	data, e := ReadPrivate(path, MaxArtifactBytes, false)
	if e != nil {
		return nil, e
	}
	if int64(len(data)) != ref.Size || Digest(data) != ref.SHA256 {
		return nil, errors.New("M5_VERIFY_FAILED: artifact hash mismatch")
	}
	return data, nil
}

// CheckPrivateTree rejects symlink ancestors and writable shared directories.
// Existing /tmp is allowed as an ancestor only for a private child owned by the
// current uid (sticky bit); files themselves never live directly in shared dirs.
func CheckPrivateTree(path string, rootOnly bool) error {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !safeOwner(info, rootOnly) {
			return errors.New("M5_RESOURCE_CONFLICT: unsafe state directory")
		}
		if !safeDirectoryMode(info, p == path) {
			return errors.New("M5_RESOURCE_CONFLICT: writable state directory")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}
func ReadPrivate(path string, limit int64, rootOnly bool) ([]byte, error) {
	if e := CheckPrivateTree(filepath.Dir(path), rootOnly); e != nil {
		return nil, e
	}
	before, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !before.Mode().IsRegular() || !safeFileMode(before) || !safeOwner(before, rootOnly) || before.Size() > limit {
		return nil, errors.New("M5_RESOURCE_CONFLICT: unsafe private file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !os.SameFile(before, after) {
		return nil, errors.New("M5_RESOURCE_CONFLICT: private file changed during open")
	}
	data, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(data)) > limit {
		return nil, errors.New("M5_OUTPUT_LIMIT: private file")
	}
	return data, nil
}
func AtomicPrivate(path string, data []byte) error {
	if len(data) > 8<<20 {
		return errors.New("M5_OUTPUT_LIMIT: state record")
	}
	parent := filepath.Dir(path)
	if e := os.MkdirAll(parent, 0700); e != nil {
		return e
	}
	if e := CheckPrivateTree(parent, false); e != nil {
		return e
	}
	if info, e := os.Lstat(path); e == nil && (!info.Mode().IsRegular() || !safeOwner(info, false) || !safeFileMode(info)) {
		return errors.New("M5_RESOURCE_CONFLICT: unsafe target record")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := os.CreateTemp(parent, ".record-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(tmp, path); e != nil {
		return fmt.Errorf("publish state: %w", e)
	}
	return syncDirectory(parent)
}
