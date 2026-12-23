package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// WorkerLaunchConfig is an engine/supervisor-local deployment descriptor, not
// an API DTO. No shell command, environment override or extra argv is accepted.
// RulesFile is the root-owned staged output of RenderNativeProfile. Its full
// content is checked, in addition to the immutable bundle's include files.
type WorkerLaunchConfig struct {
	Bundle                              *Bundle
	BinaryName, LibraryName             string
	Profile                             PreparedProfile
	RulesFile, SocketRoot, CgroupParent string
	UID, GID                            uint32
	Count                               int
	Artifacts                           waf.ArtifactIdentity
	Limits                              waf.WorkerLimits
	Resources                           ProcessLimits
	Capacity                            *WorkerCapacity
	StartupTimeout                      time.Duration
}

func (c WorkerLaunchConfig) validate(ctx context.Context) (string, string, error) {
	if ctx == nil || c.Bundle == nil || c.Capacity == nil || c.UID == 0 || c.GID == 0 || c.Count < 1 || c.Count > 16 || c.Resources.Validate() != nil || c.StartupTimeout < time.Second || c.StartupTimeout > 30*time.Second || !filepath.IsAbs(c.SocketRoot) || filepath.Clean(c.SocketRoot) != c.SocketRoot || len(c.SocketRoot) > 50 || !filepath.IsAbs(c.CgroupParent) || filepath.Clean(c.CgroupParent) != c.CgroupParent || !filepath.IsAbs(c.RulesFile) || filepath.Clean(c.RulesFile) != c.RulesFile || len(c.Profile.Configuration) < 1 || len(c.Profile.Configuration) > 256<<10 || c.Profile.ProfileDigest != c.Artifacts.ProfileDigest || c.Profile.RulesDigest != c.Artifacts.RulesDigest {
		return "", "", ErrResource
	}
	// Reuse the pool's artifact/limit validator instead of a second ABI schema.
	if _, err := waf.NewPool(waf.PoolConfig{Count: c.Count, Artifacts: c.Artifacts, Limits: c.Limits}); err != nil {
		return "", "", err
	}
	if err := c.Bundle.Verify(ctx); err != nil {
		return "", "", err
	}
	binary, bin, err := c.Bundle.Artifact(c.BinaryName)
	if err != nil || bin.Kind != "BINARY" {
		return "", "", ErrArtifact
	}
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return "", "", ErrArtifact
	}
	library, lib, err := c.Bundle.Artifact(c.LibraryName)
	if err != nil || lib.Kind != "LIBRARY" || lib.SHA256 != c.Artifacts.LibraryDigest {
		return "", "", ErrArtifact
	}
	if strings.ContainsAny(filepath.Dir(library), ":\n\r") {
		return "", "", ErrArtifact
	}
	if trustedPath(c.RulesFile) != nil || trustedPath(c.SocketRoot) != nil || trustedPath(c.CgroupParent) != nil {
		return "", "", ErrResource
	}
	sum := sha256.Sum256(c.Profile.Configuration)
	if err := verifyFile(ctx, c.RulesFile, ArtifactFile{SHA256: hex.EncodeToString(sum[:]), Bytes: gateipc.WebUint64(len(c.Profile.Configuration))}); err != nil {
		return "", "", err
	}
	return binary, library, nil
}
