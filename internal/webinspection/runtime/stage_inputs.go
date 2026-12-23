package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// WebStageInputs owns the generation's rule files and both listener originals.
// Daemon shutdown/reap must precede Close. Only inodes created here are removed.
type WebStageInputs struct {
	mu        sync.Mutex
	dir       string
	directory os.FileInfo
	files     map[string]os.FileInfo
	Bridge    *net.UnixListener
	ICAP      *net.TCPListener
	Native    BootstrapProfiles
	Rules     map[string]string
}

func PrepareWebStageInputs(ctx context.Context, bundle *Bundle, root string, gid uint32, profiles []domain.WebProfile, workers int, limits waf.WorkerLimits, resources ProcessLimits) (*WebStageInputs, error) {
	if ctx == nil || ctx.Err() != nil || bundle == nil || !squidPath(root) || len(root) > 50 || gid == 0 || len(profiles) < 1 || len(profiles) > workers || workers > 16 || resources.Validate() != nil || trustedPath(root) != nil {
		return nil, ErrResource
	}
	dir, err := os.MkdirTemp(root, "web-")
	if err != nil {
		return nil, err
	}
	s := &WebStageInputs{dir: dir, files: map[string]os.FileInfo{}, Rules: map[string]string{}}
	fail := func(err error) (*WebStageInputs, error) { return s, errors.Join(err, s.Close()) }
	s.directory, err = os.Lstat(dir)
	if err != nil {
		return fail(err)
	}
	if err = os.Chown(dir, 0, int(gid)); err != nil {
		return fail(err)
	}
	if err = os.Chmod(dir, 0710); err != nil {
		return fail(err)
	}
	ordered := append([]domain.WebProfile(nil), profiles...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	for i, p := range ordered {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		if i > 0 && p.ID == ordered[i-1].ID {
			return fail(ErrArtifact)
		}
		prepared, e := RenderNativeProfile(bundle, p, limits)
		if e != nil {
			return fail(e)
		}
		name := filepath.Join(dir, prepared.ProfileDigest+".conf")
		f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return fail(e)
		}
		stat, e := f.Stat()
		if e == nil {
			s.files[name] = stat
			// The Engine service can use a restrictive umask and a different
			// primary group from the native worker. Grant only the pinned
			// worker group read access, using this newly-created descriptor.
			e = f.Chown(0, int(gid))
			if e == nil {
				e = f.Chmod(0440)
			}
		}
		if e == nil {
			var n int
			n, e = f.Write(prepared.Configuration)
			if e == nil && n != len(prepared.Configuration) {
				e = io.ErrShortWrite
			}
			if e == nil {
				e = f.Sync()
			}
		}
		if e = errors.Join(e, f.Close()); e != nil {
			return fail(e)
		}
		count := workers / len(ordered)
		if i < workers%len(ordered) {
			count++
		}
		s.Native = append(s.Native, BootstrapProfile{Profile: p, RulesFile: name, Limits: limits, Resources: resources, Count: count})
		s.Rules[prepared.ProfileDigest] = prepared.RulesDigest
	}
	socket := filepath.Join(dir, "bridge.sock")
	s.Bridge, err = net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	if err != nil {
		return fail(err)
	}
	s.Bridge.SetUnlinkOnClose(false)
	info, err := os.Lstat(socket)
	if err != nil {
		return fail(err)
	}
	s.files[socket] = info
	if err = os.Chown(socket, 0, int(gid)); err != nil {
		return fail(err)
	}
	if err = os.Chmod(socket, 0660); err != nil {
		return fail(err)
	}
	s.ICAP, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fail(err)
	}
	return s, nil
}

func (s *WebStageInputs) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Bridge != nil {
		_ = s.Bridge.Close()
		s.Bridge = nil
	}
	if s.ICAP != nil {
		_ = s.ICAP.Close()
		s.ICAP = nil
	}
	if s.dir == "" {
		return nil
	}
	actual, err := os.Lstat(s.dir)
	if err != nil || s.directory == nil || !os.SameFile(s.directory, actual) {
		return ErrResource
	}
	for path, want := range s.files {
		current, e := os.Lstat(path)
		if e != nil || !os.SameFile(current, want) {
			return ErrResource
		}
	}
	for path := range s.files {
		if err = os.Remove(path); err != nil {
			return err
		}
		delete(s.files, path)
	}
	if err = os.Remove(s.dir); err != nil {
		return err
	}
	s.dir = ""
	return nil
}
