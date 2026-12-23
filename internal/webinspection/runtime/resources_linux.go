//go:build linux

package runtime

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/kltngfw/ngfw/internal/domain"
	"golang.org/x/sys/unix"
)

// ResourceGroup owns a newly-created cgroup-v2 child, never an existing service
// cgroup. The parent must already be delegated with memory/pids/cpu controllers.
// This helper does not modify parent subtree_control or migrate existing PIDs.
type ResourceGroup struct {
	mu       sync.Mutex
	path     string
	fd       int
	identity unix.Stat_t
	limits   ProcessLimits
	closed   bool
}

func NewResourceGroup(parent, epoch string, limits ProcessLimits) (*ResourceGroup, error) {
	if limits.Validate() != nil || !domain.ValidGateInstanceID(epoch) || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || trustedPath(parent) != nil {
		return nil, ErrResource
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrResource
	}
	defer unix.Close(parentFD)
	var fs unix.Statfs_t
	if unix.Fstatfs(parentFD, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, ErrResource
	}
	controllers, err := readResource(parentFD, "cgroup.subtree_control", 256)
	if err != nil {
		return nil, ErrResource
	}
	available := map[string]bool{}
	for _, v := range strings.Fields(controllers) {
		available[v] = true
	}
	if !available["memory"] || !available["pids"] || !available["cpu"] {
		return nil, ErrResource
	}
	name := "web-" + epoch
	if unix.Mkdirat(parentFD, name, 0700) != nil {
		return nil, ErrResource
	} // EEXIST is never adoption
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
		return nil, ErrResource
	}
	g := &ResourceGroup{path: filepath.Join(parent, name), fd: fd, limits: limits}
	if unix.Fstat(fd, &g.identity) != nil {
		unix.Close(fd)
		_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
		return nil, ErrResource
	}
	settings := []struct{ name, value string }{{"memory.max", strconv.FormatUint(limits.MemoryBytes, 10)}, {"memory.swap.max", "0"}, {"pids.max", strconv.FormatUint(uint64(limits.PIDs), 10)}, {"cpu.max", strconv.FormatUint(limits.CPUQuotaMicros, 10) + " " + strconv.FormatUint(limits.CPUPeriodMicros, 10)}}
	for _, setting := range settings {
		if g.write(setting.name, setting.value) != nil {
			return g.creationFailure()
		}
		actual, e := readResource(g.fd, setting.name, 256)
		if e != nil || strings.TrimSpace(actual) != setting.value {
			return g.creationFailure()
		}
	}
	return g, nil
}

// A partial cleanup failure returns the quarantined handle along with the
// error. The supervisor must retain it for recovery, never treat it as READY.
func (g *ResourceGroup) creationFailure() (*ResourceGroup, error) {
	if g.Close() != nil {
		return g, ErrResource
	}
	return nil, ErrResource
}

func readResource(fd int, name string, maximum int) (string, error) {
	f, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", ErrResource
	}
	file := os.NewFile(uintptr(f), name)
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum+1)))
	if err != nil || len(data) > maximum {
		return "", ErrResource
	}
	return string(data), nil
}
func (g *ResourceGroup) write(name, value string) error {
	f, err := unix.Openat(g.fd, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrResource
	}
	defer unix.Close(f)
	n, err := unix.Write(f, []byte(value))
	if err != nil || n != len(value) {
		return ErrResource
	}
	return nil
}
func (g *ResourceGroup) verify() error {
	if g == nil || g.closed {
		return ErrResource
	}
	var actual unix.Stat_t
	if unix.Fstatat(unix.AT_FDCWD, g.path, &actual, unix.AT_SYMLINK_NOFOLLOW) != nil || actual.Dev != g.identity.Dev || actual.Ino != g.identity.Ino || actual.Uid != 0 || actual.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrResource
	}
	return nil
}
func parseResourceCounters(raw string) (map[string]uint64, error) {
	out := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, ErrResource
		}
		if _, exists := out[fields[0]]; exists {
			return nil, ErrResource
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, ErrResource
		}
		out[fields[0]] = n
	}
	return out, nil
}
func (g *ResourceGroup) usage() (ProcessUsage, error) {
	var out ProcessUsage
	for _, entry := range []struct {
		name string
		dest *uint64
	}{{"memory.current", &out.MemoryBytes}, {"pids.current", &out.PIDs}} {
		raw, err := readResource(g.fd, entry.name, 256)
		if err != nil {
			return out, err
		}
		*entry.dest, err = strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return out, ErrResource
		}
	}
	raw, err := readResource(g.fd, "memory.events", 4096)
	if err != nil {
		return out, err
	}
	events, err := parseResourceCounters(raw)
	if err != nil {
		return out, err
	}
	oom, ok := events["oom_kill"]
	if !ok {
		return out, ErrResource
	}
	out.OOMKills = oom
	raw, err = readResource(g.fd, "cgroup.events", 4096)
	if err != nil {
		return out, err
	}
	events, err = parseResourceCounters(raw)
	if err != nil {
		return out, err
	}
	populated, ok := events["populated"]
	if !ok || populated > 1 {
		return out, ErrResource
	}
	out.Populated = populated == 1
	return out, nil
}
func (g *ResourceGroup) Usage() (ProcessUsage, error) {
	if g == nil {
		return ProcessUsage{}, ErrResource
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.verify() != nil {
		return ProcessUsage{}, ErrResource
	}
	return g.usage()
}

// Start uses clone3's CLONE_INTO_CGROUP through Go's supported process API.
// There is no fork-then-migrate interval in which the child can allocate outside
// its ceiling. The caller still owns cmd.Wait and native buffer reaping.
func (g *ResourceGroup) Start(cmd *exec.Cmd) error {
	if g == nil || cmd == nil || cmd.Process != nil {
		return ErrResource
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.verify() != nil {
		return ErrResource
	}
	attrs := syscall.SysProcAttr{}
	if cmd.SysProcAttr != nil {
		attrs = *cmd.SysProcAttr
		if attrs.UseCgroupFD {
			return ErrResource
		}
	}
	attrs.UseCgroupFD = true
	attrs.CgroupFD = g.fd
	previous := cmd.SysProcAttr
	cmd.SysProcAttr = &attrs
	if err := cmd.Start(); err != nil {
		cmd.SysProcAttr = previous
		return ErrResource
	}
	return nil
}

// Kill acts only on the exact owned group. It is not proof of Wait/reaping,
// and cannot release the pool's BudgetLease or make a worker slot reusable.
func (g *ResourceGroup) Kill() error {
	if g == nil {
		return ErrResource
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.verify() != nil {
		return ErrResource
	}
	return g.write("cgroup.kill", "1")
}
func (g *ResourceGroup) Close() error {
	if g == nil {
		return ErrResource
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	if g.verify() != nil {
		return ErrResource
	}
	usage, err := g.usage()
	if err != nil {
		return err
	}
	if usage.Populated || usage.PIDs != 0 {
		return ErrResourceBusy
	}
	// rmdir only, never recursive removal or global cgroup cleanup. Preserve
	// identity and the FD if removal fails, so recovery can inspect this owner.
	if unix.Rmdir(g.path) != nil {
		return ErrResource
	}
	g.closed = true
	return unix.Close(g.fd)
}
