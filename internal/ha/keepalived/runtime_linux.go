//go:build linux

package keepalived

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"golang.org/x/sys/unix"
)

// ProtectedDump has no configurable path: the installer owns the directory and
// service-only dump mapping. Every read validates the descriptor and pathname.
type ProtectedDump struct{}

func dumpRead(ctx context.Context, body bool) ([]byte, DumpStamp, error) {
	var stamp DumpStamp
	if e := ctx.Err(); e != nil {
		return nil, stamp, e
	}
	if e := state.CheckPrivateTree(filepath.Dir(DumpPath), true); e != nil {
		return nil, stamp, e
	}
	fd, e := unix.Open(DumpPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, stamp, e
	}
	f := os.NewFile(uintptr(fd), DumpPath)
	defer f.Close()
	var a, b, atPath unix.Stat_t
	if e := unix.Fstat(fd, &a); e != nil {
		return nil, stamp, e
	}
	if a.Mode&unix.S_IFMT != unix.S_IFREG || a.Mode&07777 != 0600 || a.Uid != 0 || a.Nlink != 1 || a.Size < 0 || a.Size > maxSnapshotBytes {
		return nil, stamp, statusError()
	}
	var raw []byte
	if body {
		raw, e = io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
		if e != nil {
			return nil, stamp, e
		}
		if len(raw) > maxSnapshotBytes {
			return nil, stamp, statusError()
		}
	}
	if unix.Fstat(fd, &b) != nil || unix.Lstat(DumpPath, &atPath) != nil || fileStamp(a) != fileStamp(b) || fileStamp(b) != fileStamp(atPath) {
		return nil, stamp, haError("STATUS", "M5_DUMP_CHANGED")
	}
	return raw, fileStamp(b), ctx.Err()
}
func fileStamp(s unix.Stat_t) DumpStamp {
	return DumpStamp{Device: uint64(s.Dev), Inode: s.Ino, Size: s.Size, ModifiedNS: s.Mtim.Nano(), ChangedNS: s.Ctim.Nano()}
}
func (ProtectedDump) Stamp(ctx context.Context) (DumpStamp, error) {
	_, s, e := dumpRead(ctx, false)
	return s, e
}
func (ProtectedDump) Read(ctx context.Context) ([]byte, DumpStamp, error) { return dumpRead(ctx, true) }

type PIDFDSource struct {
	Runner   ex.Runner
	Services ex.ServiceManager
}
type pinnedProcess struct {
	fd       int
	identity ProcessIdentity
	runner   ex.Runner
	cgroup   string
}

func (p PIDFDSource) Open(ctx context.Context, pid int) (DumpProcess, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if p.Runner == nil || p.Services == nil || pid <= 0 {
		return nil, statusError()
	}
	unit, e := p.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !unit.Loaded || !unit.Active || unit.PID != pid || unit.CGroup == "/" || !strings.HasPrefix(unit.CGroup, "/") || filepath.Clean(unit.CGroup) != unit.CGroup {
		return nil, haError("STATUS", "M5_PROCESS_CHANGED")
	}
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return nil, e
	}
	closeOnError := func(err error) (DumpProcess, error) { _ = unix.Close(fd); return nil, err }
	proc := "/proc/" + strconv.Itoa(pid)
	// Bind to the fixed unit's cgroup and pidfd. Reading another privileged
	// daemon's /proc/PID/exe would require SYS_PTRACE with the engine's smaller
	// capset. The installed profile separately verifies binary + unit hashes.
	group, e := processCGroup(pid)
	if e != nil || group != unit.CGroup {
		return closeOnError(statusError())
	}
	stat, e := os.ReadFile(proc + "/stat")
	if e != nil || len(stat) > 8192 {
		return closeOnError(statusError())
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return closeOnError(statusError())
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 {
		return closeOnError(statusError())
	}
	start, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || start == 0 {
		return closeOnError(statusError())
	}
	after, e := p.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !after.Loaded || !after.Active || after.PID != pid || after.CGroup != unit.CGroup {
		return closeOnError(haError("STATUS", "M5_PROCESS_CHANGED"))
	}
	h := &pinnedProcess{fd: fd, identity: ProcessIdentity{PID: pid, StartTicks: start}, runner: p.Runner, cgroup: group}
	if e := h.Alive(ctx); e != nil {
		return closeOnError(e)
	}
	return h, nil
}
func (p *pinnedProcess) Identity() ProcessIdentity { return p.identity }
func (p *pinnedProcess) Alive(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	fd := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, e := unix.Poll(fd, 0)
	if e != nil {
		return e
	}
	if n != 0 {
		return haError("STATUS", "M5_PROCESS_CHANGED")
	}
	group, e := processCGroup(p.identity.PID)
	if e != nil || group != p.cgroup {
		return haError("STATUS", "M5_PROCESS_CHANGED")
	}
	return nil
}
func processCGroup(pid int) (string, error) {
	raw, e := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if e != nil || len(raw) > 8192 {
		return "", statusError()
	}
	line := strings.TrimSuffix(string(raw), "\n")
	if !strings.HasPrefix(line, "0::/") || strings.ContainsAny(line, "\r\n\x00") {
		return "", haError("STATUS", "M5_CAPABILITY_UNSUPPORTED")
	}
	return strings.TrimPrefix(line, "0::"), nil
}
func (p *pinnedProcess) RequestJSON(ctx context.Context) error {
	if e := p.Alive(ctx); e != nil {
		return e
	}
	r, e := p.runner.Run(ctx, ex.Command{Tool: ex.Keepalived, Phase: ex.Status, Args: []string{"--signum=JSON"}})
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr || len(r.Stderr) > 0 || len(r.Stdout) > 8 {
		return statusError()
	}
	n, e := strconv.Atoi(strings.TrimSpace(string(r.Stdout)))
	if e != nil || n < 34 || n > 64 {
		return statusError()
	}
	// Never kill(pid): a pidfd binds the actual process even if the service
	// changes or an old numeric PID is recycled while the request is in flight.
	if e := unix.PidfdSendSignal(p.fd, unix.Signal(n), nil, 0); e != nil {
		return e
	}
	return p.Alive(ctx)
}
func (p *pinnedProcess) Close() error { return unix.Close(p.fd) }
