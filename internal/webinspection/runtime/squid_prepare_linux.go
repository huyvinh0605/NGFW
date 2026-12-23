//go:build linux

package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
)

// SquidPreparation owns immutable generated files and its bounded parser child.
// A failed reap retains the handle and capacity for reconciliation. It never
// removes a bundle, existing service, directory tree, or replacement inode.
type SquidPreparation struct {
	mu             sync.Mutex
	config         SquidPreparationConfig
	assets         SquidHTTPAssets
	binary, dir    string
	directory      os.FileInfo
	files          map[string]os.FileInfo
	group          *ResourceGroup
	allocation     *workerAllocation
	cmd            *exec.Cmd
	done           chan struct{}
	waitErr        error
	parsed, closed bool
	started        bool
	child          SquidChildReceipt
}

func PrepareSquidHTTP(ctx context.Context, c SquidPreparationConfig) (*SquidPreparation, error) {
	if os.Geteuid() != 0 {
		return nil, ErrResource
	}
	binary, assets, err := c.validate(ctx)
	if err != nil {
		return nil, err
	}
	a, err := c.Capacity.reserve(c.Resources)
	if err != nil {
		return nil, err
	}
	p := &SquidPreparation{config: c, assets: assets, binary: binary, allocation: a, files: make(map[string]os.FileInfo)}
	fail := func(cause error) (*SquidPreparation, error) {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return p, errors.Join(cause, p.Close(cleanup))
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail(ErrResource)
	}
	p.dir = filepath.Join(c.StageRoot, "squid-"+hex.EncodeToString(nonce[:]))
	if err = os.Mkdir(p.dir, 0755); err != nil {
		p.dir = ""
		return fail(ErrResource)
	}
	p.directory, err = os.Lstat(p.dir)
	if err != nil {
		return fail(ErrResource)
	}
	for _, item := range []struct {
		name string
		data []byte
	}{{"squid.conf", assets.Configuration}, {"descriptor.json", assets.Descriptor}} {
		f, e := os.OpenFile(filepath.Join(p.dir, item.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
		if e != nil {
			return fail(ErrResource)
		}
		info, e := f.Stat()
		if e != nil {
			f.Close()
			return fail(ErrResource)
		}
		p.files[item.name] = info
		// Public pinned inputs must remain readable by the non-root child,
		// independently of the Engine service umask.
		if e = f.Chmod(0444); e != nil {
			f.Close()
			return fail(ErrResource)
		}
		n, e := f.Write(item.data)
		if e == nil && n != len(item.data) {
			e = ErrResource
		}
		e = errors.Join(e, f.Sync(), f.Close())
		if e != nil {
			return fail(ErrResource)
		}
	}
	if os.Chmod(p.dir, 0555) != nil {
		return fail(ErrResource)
	}
	p.group, err = NewResourceGroup(c.CgroupParent, hex.EncodeToString(nonce[:]), c.Resources)
	if err != nil {
		return fail(err)
	}
	deadline, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	if deadline.Err() != nil {
		return fail(deadline.Err())
	}
	cmd := exec.Command(binary, "-k", "parse", "-f", filepath.Join(p.dir, "squid.conf"))
	cmd.Dir = p.dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "SENTINEL_WEB_DESCRIPTOR=" + filepath.Join(p.dir, "descriptor.json")}
	// The TPROXY parser checks CAP_NET_ADMIN. This short-lived root child runs
	// only the pinned parser/template; nil stdio prevents parser data in logs.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	closeTLS, e := attachSquidTLS(cmd, c.HTTP.TLS, 0, 0)
	defer closeTLS()
	if e != nil {
		return fail(e)
	}
	if err = p.group.Start(cmd); err != nil {
		return fail(err)
	}
	p.cmd = cmd
	p.done = make(chan struct{})
	go func() { p.waitErr = cmd.Wait(); close(p.done) }()
	select {
	case <-deadline.Done():
		return fail(deadline.Err())
	case <-p.done:
	}
	if p.waitErr != nil || deadline.Err() != nil {
		return fail(ErrResource)
	}
	if err = p.group.Close(); err != nil {
		return fail(err)
	}
	p.group = nil
	p.allocation.release()
	p.allocation = nil
	p.parsed = true
	if _, err = p.Verify(ctx); err != nil {
		return fail(err)
	}
	return p, nil
}

// Verify is required again immediately before the eventual process launch.
// A parse receipt does not survive file replacement or bundle mutation.
func (p *SquidPreparation) Verify(ctx context.Context) (SquidParseReceipt, error) {
	if p == nil || ctx == nil {
		return SquidParseReceipt{}, ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifyLocked(ctx)
}

func (p *SquidPreparation) verifyLocked(ctx context.Context) (SquidParseReceipt, error) {
	if p.closed || !p.parsed {
		return SquidParseReceipt{}, ErrArtifact
	}
	if _, _, err := p.config.validate(ctx); err != nil {
		return SquidParseReceipt{}, err
	}
	actual, err := os.Lstat(p.dir)
	if err != nil || p.directory == nil || !os.SameFile(actual, p.directory) || trustedPath(p.dir) != nil {
		return SquidParseReceipt{}, ErrArtifact
	}
	for _, item := range []struct {
		name, digest string
		size         int
	}{{"squid.conf", p.assets.ConfigurationDigest, len(p.assets.Configuration)}, {"descriptor.json", p.assets.DescriptorDigest, len(p.assets.Descriptor)}} {
		name := filepath.Join(p.dir, item.name)
		actual, err = os.Lstat(name)
		if err != nil || p.files[item.name] == nil || !os.SameFile(actual, p.files[item.name]) || trustedPath(name) != nil || verifyFile(ctx, name, ArtifactFile{SHA256: item.digest, Bytes: gateipc.WebUint64(item.size)}) != nil {
			return SquidParseReceipt{}, ErrArtifact
		}
	}
	_, f, err := p.config.Bundle.Artifact("bin/squid")
	if err != nil {
		return SquidParseReceipt{}, err
	}
	return SquidParseReceipt{Binary: p.binary, Configuration: filepath.Join(p.dir, "squid.conf"), Descriptor: filepath.Join(p.dir, "descriptor.json"), BinaryDigest: f.SHA256, ConfigurationDigest: p.assets.ConfigurationDigest, DescriptorDigest: p.assets.DescriptorDigest}, nil
}

func (p *SquidPreparation) Close(ctx context.Context) error {
	if p == nil || ctx == nil {
		return ErrResource
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.done != nil {
		select {
		case <-p.done:
		default:
			if p.group != nil {
				_ = p.group.Kill()
			}
			_ = p.cmd.Process.Kill()
			select {
			case <-p.done:
			case <-ctx.Done():
				return errors.Join(ErrResourceBusy, ctx.Err())
			}
		}
	}
	if p.group != nil {
		for {
			err := p.group.Close()
			if !errors.Is(err, ErrResourceBusy) {
				if err != nil {
					return err
				}
				break
			}
			select {
			case <-ctx.Done():
				return errors.Join(ErrResourceBusy, ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
		p.group = nil
	}
	if p.dir != "" {
		actual, err := os.Lstat(p.dir)
		if err != nil || p.directory == nil || !os.SameFile(actual, p.directory) {
			return ErrResource
		}
		// Verify every recorded inode before removing any. No RemoveAll, and no
		// deleting a substitute file just because it has the same pathname.
		for name, info := range p.files {
			actual, err = os.Lstat(filepath.Join(p.dir, name))
			if err != nil || !os.SameFile(actual, info) {
				return ErrResource
			}
		}
		for name := range p.files {
			if os.Remove(filepath.Join(p.dir, name)) != nil {
				return ErrResource
			}
			delete(p.files, name)
		}
		if os.Remove(p.dir) != nil {
			return ErrResource
		}
		p.dir = ""
	}
	p.allocation.release()
	p.allocation = nil
	return nil
}
