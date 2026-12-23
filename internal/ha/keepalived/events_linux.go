//go:build linux

package keepalived

import (
	"context"
	"io"
	"sync"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"golang.org/x/sys/unix"
)

type ProtectedEvents struct{}
type fifoStream struct {
	mu            sync.Mutex
	fd            int
	device, inode uint64
	framer        eventFramer
}

// Only provisioned, root-private FIFOs at the fixed path are accepted. The
// observer never creates/unlinks a FIFO or keeps a writer open to hide EOF.
func (ProtectedEvents) Open(ctx context.Context) (EventStream, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := state.CheckPrivateTree(RuntimeDirectory, true); e != nil {
		return nil, e
	}
	fd, e := unix.Open(EventsPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	s := &fifoStream{fd: fd}
	var info unix.Stat_t
	if e = unix.Fstat(fd, &info); e == nil {
		s.device, s.inode = uint64(info.Dev), info.Ino
		e = s.check()
	}
	if e == nil {
		e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if e != nil {
		_ = unix.Close(fd)
		return nil, e
	}
	return s, nil
}
func (s *fifoStream) check() error {
	var fd, path unix.Stat_t
	if s.fd < 0 || unix.Fstat(s.fd, &fd) != nil || unix.Lstat(EventsPath, &path) != nil {
		return haError("EVENTS", "M5_FIFO_UNAVAILABLE")
	}
	valid := func(v unix.Stat_t) bool {
		return v.Mode&unix.S_IFMT == unix.S_IFIFO && v.Mode&07777 == 0600 && v.Uid == 0 && v.Nlink == 1 && uint64(v.Dev) == s.device && v.Ino == s.inode
	}
	if !valid(fd) || !valid(path) {
		return haError("EVENTS", "M5_FIFO_REPLACED")
	}
	return nil
}
func (s *fifoStream) Read(ctx context.Context) (EventBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return EventBatch{}, e
	}
	if e := s.check(); e != nil {
		return EventBatch{}, e
	}
	// One 100ms poll and one bounded nonblocking read per call. Close waits at
	// most this poll rather than closing a reused descriptor under a reader.
	poll := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
	n, e := unix.Poll(poll, 100)
	if e == unix.EINTR {
		return EventBatch{}, ctx.Err()
	}
	if e != nil {
		return EventBatch{}, e
	}
	if e = ctx.Err(); e != nil {
		return EventBatch{}, e
	}
	if e = s.check(); e != nil {
		return EventBatch{}, e
	}
	if n == 0 {
		return EventBatch{}, nil
	}
	if poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
		return EventBatch{}, haError("EVENTS", "M5_FIFO_UNAVAILABLE")
	}
	var buf [eventReadBytes]byte
	n, e = unix.Read(s.fd, buf[:])
	if e == unix.EAGAIN || e == unix.EINTR {
		return EventBatch{}, nil
	}
	if e != nil {
		return EventBatch{}, e
	}
	if n == 0 {
		return EventBatch{}, io.EOF
	}
	if e = s.check(); e != nil {
		return EventBatch{}, e
	}
	return s.framer.feed(buf[:n]), ctx.Err()
}
func (s *fifoStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		return nil
	}
	e := unix.Close(s.fd)
	s.fd = -1
	s.framer = eventFramer{}
	return e
}
