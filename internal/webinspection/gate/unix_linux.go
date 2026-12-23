//go:build linux

package gate

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// The exclusive lock and its persisted device/inode identify the socket
// owned by the last server, including after an unclean Engine exit.
func (s *Server) ServeUnix(ctx context.Context, path string) (err error) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.Handler == nil && s.Control == nil || s.Handler != nil && s.Authorize == nil || os.Geteuid() != 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 107 {
		return ErrRejected
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, e := os.Lstat(parent)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return ErrRejected
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return ErrRejected
		}
		if parent == "/" {
			break
		}
	}
	fd, e := unix.Open(path+".owner", unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDWR|unix.O_CREAT|unix.O_NONBLOCK, 0600)
	if e != nil {
		return ErrRejected
	}
	lock := os.NewFile(uintptr(fd), "gate-owner")
	defer lock.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrRejected
	}
	if node, e := os.Lstat(path); e == nil {
		stat, ok := node.Sys().(*syscall.Stat_t)
		if !ok || node.Mode()&os.ModeSocket == 0 || stat.Uid != 0 || node.Mode().Perm() != 0600 {
			return ErrRejected
		}
		record, e := io.ReadAll(io.LimitReader(lock, 81))
		if e != nil || string(record) != fmt.Sprintf("%d %d\n", stat.Dev, stat.Ino) {
			return ErrRejected
		}
		if e = os.Remove(path); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: path})
	if err != nil {
		return ErrRejected
	}
	l.SetUnlinkOnClose(false)
	owned, err := os.Lstat(path)
	if err != nil {
		l.Close()
		return ErrRejected
	}
	defer func() {
		_ = l.Close()
		current, e := os.Lstat(path)
		if e != nil || !os.SameFile(owned, current) {
			err = errors.Join(err, ErrRejected)
			return
		}
		err = errors.Join(err, os.Remove(path))
	}()
	if err = os.Chmod(path, 0600); err != nil {
		return ErrRejected
	}
	stSocket := owned.Sys().(*syscall.Stat_t)
	if e = lock.Truncate(0); e != nil {
		return e
	}
	if _, e = lock.WriteAt([]byte(fmt.Sprintf("%d %d\n", stSocket.Dev, stSocket.Ino)), 0); e != nil {
		return e
	}
	if e = lock.Sync(); e != nil {
		return e
	}
	return s.Serve(ctx, l)
}
