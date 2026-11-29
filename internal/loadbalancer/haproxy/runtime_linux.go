//go:build linux

package haproxy

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func verifySocket(socket string, uid uint32) error {
	for p := filepath.Dir(socket); ; p = filepath.Dir(p) {
		i, e := os.Lstat(p)
		if e != nil {
			return e
		}
		s, ok := i.Sys().(*syscall.Stat_t)
		if !ok || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || (s.Uid != 0 && (p != filepath.Dir(socket) || s.Uid != uid)) || (i.Mode().Perm()&0022 != 0 && (p == filepath.Dir(socket) || i.Mode()&os.ModeSticky == 0)) {
			return errors.New("M5_RESOURCE_CONFLICT: runtime socket directory")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	i, e := os.Lstat(socket)
	if e != nil {
		return e
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || i.Mode()&os.ModeSocket == 0 || s.Uid != uid || i.Mode().Perm()&0007 != 0 {
		return errors.New("M5_RESOURCE_CONFLICT: runtime socket")
	}
	return nil
}
func verifyPeer(c net.Conn, uid uint32) error {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return observationError()
	}
	r, e := u.SyscallConn()
	if e != nil {
		return e
	}
	var cred *unix.Ucred
	var inner error
	e = r.Control(func(fd uintptr) { cred, inner = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || inner != nil || cred == nil || cred.Uid != uid {
		return errors.New("M5_RESOURCE_CONFLICT: runtime socket peer")
	}
	return nil
}
