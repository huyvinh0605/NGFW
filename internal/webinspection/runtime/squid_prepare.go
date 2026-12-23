package runtime

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection/completion"
)

// SquidPreparationConfig is local deployment metadata, not an API command.
// The parser shares the existing cgroup/capacity implementation with native
// workers. Capacity must include simultaneously active and staged processes.
type SquidPreparationConfig struct {
	Bundle                  *Bundle
	HTTP                    SquidHTTPConfig
	StageRoot, CgroupParent string
	Resources               ProcessLimits
	Capacity                *WorkerCapacity
	Timeout                 time.Duration
}

func (c SquidPreparationConfig) validate(ctx context.Context) (string, SquidHTTPAssets, error) {
	if ctx == nil || ctx.Err() != nil || c.Bundle == nil || c.Capacity == nil || c.Resources.Validate() != nil || c.Timeout < time.Second || c.Timeout > 30*time.Second || !squidPath(c.StageRoot) || !squidPath(c.CgroupParent) {
		return "", SquidHTTPAssets{}, ErrResource
	}
	if trustedPath(c.StageRoot) != nil || trustedPath(c.CgroupParent) != nil {
		return "", SquidHTTPAssets{}, ErrResource
	}
	if err := c.Bundle.Verify(ctx); err != nil {
		return "", SquidHTTPAssets{}, err
	}
	binary, f, err := c.Bundle.Artifact("bin/squid")
	if err != nil || f.Kind != "BINARY" {
		return "", SquidHTTPAssets{}, ErrArtifact
	}
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || !squidPath(filepath.ToSlash(binary)) {
		return "", SquidHTTPAssets{}, ErrArtifact
	}
	if c.HTTP.TLSRequired {
		if err := verifyTLSConnector(binary); err != nil {
			return "", SquidHTTPAssets{}, err
		}
	}
	a, err := RenderSquidHTTP(c.Bundle, c.HTTP)
	return binary, a, err
}

// SquidParseReceipt proves only exact staged files passed the pinned parser.
// It is deliberately not a component READY or permission to intercept traffic.
type SquidParseReceipt struct {
	Binary, Configuration, Descriptor                   string
	BinaryDigest, ConfigurationDigest, DescriptorDigest string
}

// A child receipt is local process/listener evidence, not Engine acceptance.
// The caller must already be in the deployment's authorized network namespace;
// this owner never creates routes, changes nftables or enters another namespace.
type SquidStartConfig struct {
	UID, GID       uint32
	NamespaceInode uint64
}
type SquidChildReceipt struct {
	Process        completion.PeerIdentity
	NamespaceInode uint64
	HTTP, Internal netip.AddrPort
}
