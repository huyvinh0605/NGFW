//go:build linux

package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"golang.org/x/sys/unix"
)

// GenerationResources owns a new empty cgroup subtree. All descendants of the
// daemon, including Squid and native workers, are charged to this subtree.
type GenerationResources struct {
	mu           sync.Mutex
	group        *ResourceGroup
	reservations []*workerAllocation
}

func ReserveGeneration(parent string, capacity *WorkerCapacity, ceiling ProcessLimits, limits []ProcessLimits) (*GenerationResources, error) {
	if ceiling.Validate() != nil {
		return nil, ErrResource
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	slots, err := capacity.reserveSet(limits)
	if err != nil {
		return nil, err
	}
	r := &GenerationResources{reservations: slots}
	fail := func(e error) (*GenerationResources, error) { return r, errors.Join(e, r.Close()) }
	// Capacity reservations must cover the aggregate enforceable ceiling.
	var memory, pids uint64
	for _, l := range limits {
		memory += l.MemoryBytes
		pids += uint64(l.PIDs)
	}
	if ceiling.MemoryBytes != memory || uint64(ceiling.PIDs) != pids {
		return fail(ErrResource)
	}
	r.group, err = NewResourceGroup(parent, hex.EncodeToString(nonce[:]), ceiling)
	if err != nil {
		return fail(err)
	}
	g := r.group
	if err = g.write("cgroup.subtree_control", "+cpu +memory +pids"); err != nil {
		return fail(err)
	}
	raw, err := readResource(g.fd, "cgroup.subtree_control", 256)
	if err != nil {
		return fail(err)
	}
	seen := map[string]bool{}
	for _, v := range strings.Fields(raw) {
		seen[v] = true
	}
	if !seen["cpu"] || !seen["memory"] || !seen["pids"] {
		return fail(ErrResource)
	}
	return r, nil
}

func (r *GenerationResources) Path() string { return r.group.path }

func (r *GenerationResources) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.group != nil {
		if err := r.group.Close(); err != nil {
			return err
		}
	}
	for _, a := range r.reservations {
		a.release()
	}
	r.reservations = nil
	return nil
}

func (r *GenerationResources) ParentIdentity() (uint64, uint64, error) {
	var stat unix.Stat_t
	if err := unix.Stat(filepath.Dir(r.Path()), &stat); err != nil {
		return 0, 0, err
	}
	return uint64(stat.Dev), stat.Ino, nil
}

// A closed socket or missing heartbeat cannot prove that descendants have
// stopped writing. Check the entire previously owned subtree and supervisor.
func VerifyGenerationGone(parent, path string, dev, ino uint64, peer completion.PeerIdentity) error {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) == "" || peer.BootID == "" {
		return ErrResource
	}
	if strings.TrimSpace(string(boot)) != peer.BootID {
		return nil
	}
	if filepath.Dir(path) != parent || !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(filepath.Base(path), "web-") || !domain.ValidGateInstanceID(strings.TrimPrefix(filepath.Base(path), "web-")) || trustedPath(parent) != nil || ino == 0 {
		return ErrResource
	}
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != dev || st.Ino != ino || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrResource
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(int(peer.PID))); err == nil {
		live, e := processIncarnation(int(peer.PID), peer.UID, peer.GID)
		if e != nil || live == peer {
			return ErrResource
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	child, err := unix.Openat(fd, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(child)
	raw, err := readResource(child, "cgroup.events", 4096)
	if err != nil {
		return err
	}
	events, err := parseResourceCounters(raw)
	populated, ok := events["populated"]
	if err != nil || !ok || populated != 0 {
		return ErrResource
	}
	return nil
}

// Recovery also accounts for a staged or draining generation left by a
// transaction interrupted before its descriptor could be published.
func VerifyWebSubtreesIdle(parent string) error {
	if trustedPath(parent) != nil {
		return ErrResource
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(int(dir.Fd()), &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrResource
	}
	for {
		entries, e := dir.ReadDir(64)
		if e != nil && e != io.EOF {
			return e
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "web-") || !domain.ValidGateInstanceID(strings.TrimPrefix(name, "web-")) {
				continue
			}
			fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if errors.Is(e, unix.ENOENT) {
				continue
			}
			if e != nil {
				return e
			}
			raw, e := readResource(fd, "cgroup.events", 4096)
			unix.Close(fd)
			if e != nil {
				return e
			}
			counters, e := parseResourceCounters(raw)
			populated, ok := counters["populated"]
			if e != nil || !ok || populated != 0 {
				return ErrResourceBusy
			}
		}
		if e == io.EOF {
			return nil
		}
	}
}
