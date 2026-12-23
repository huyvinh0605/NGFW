package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/kltngfw/ngfw/internal/gateipc"
)

var ErrArtifact = errors.New("WEB_ARTIFACT_MISMATCH")

// The engine/installer pins the manifest digest; the bundle cannot authenticate
// itself by supplying a digest next to untrusted files. No private keys belong
// in this manifest. Native profile/include validation is a separate prepare step.
type BundlePin struct{ ID, ManifestSHA256 string }
type ArtifactFile struct {
	Path   string            `json:"path"`
	SHA256 string            `json:"sha256"`
	Bytes  gateipc.WebUint64 `json:"bytes"`
	Kind   string            `json:"kind"`
}
type BundleManifest struct {
	Version              uint16        `json:"version"`
	ID                   string        `json:"id"`
	SquidVersion         string        `json:"squid_version"`
	ModSecurityVersion   string        `json:"modsecurity_version"`
	CRSVersion           string        `json:"crs_version"`
	NormalizationVersion string        `json:"normalization_version"`
	Files                ArtifactFiles `json:"files"`
}
type Bundle struct {
	root     string
	pin      BundlePin
	manifest BundleManifest
	files    map[string]ArtifactFile
}
type ArtifactFiles []ArtifactFile

func (files *ArtifactFiles) UnmarshalJSON(raw []byte) error {
	values, err := gateipc.DecodeWebArray[ArtifactFile](raw, 1024)
	if err != nil {
		return ErrArtifact
	}
	*files = values
	return nil
}

func validDigest(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }
func validID(s string) bool {
	return len(s) > 0 && len(s) <= 64 && s != "." && s != ".." && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}
func relativeFile(s string) bool {
	return s != "" && len(s) <= 240 && !strings.ContainsAny(s, "\\:\x00\r\n\t") && !strings.HasPrefix(s, "/") && path.Clean(s) == s && s != "." && s != ".." && !strings.HasPrefix(s, "../")
}

// LoadWebBundle validates bounded bytes and every pinned file with the Linux
// ownership verifier. It does not start processes, open release barriers, or
// claim that the SecLang include/action graph has passed native preparation.
func LoadWebBundle(ctx context.Context, root string, pin BundlePin) (*Bundle, error) {
	return loadBundle(ctx, root, pin, trustedPath)
}

func loadBundle(ctx context.Context, root string, pin BundlePin, trust func(string) error) (*Bundle, error) {
	if ctx == nil || trust == nil || !filepath.IsAbs(root) || !validID(pin.ID) || !validDigest(pin.ManifestSHA256) {
		return nil, ErrArtifact
	}
	base := filepath.Join(filepath.Clean(root), pin.ID)
	if err := trust(base); err != nil {
		return nil, ErrArtifact
	}
	manifestPath := filepath.Join(base, "manifest.json")
	if err := trust(manifestPath); err != nil {
		return nil, ErrArtifact
	}
	data, err := readBounded(ctx, manifestPath, 256<<10)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pin.ManifestSHA256 {
		return nil, ErrArtifact
	}
	var m BundleManifest
	if gateipc.DecodeWebObject(data, &m, "version", "id", "squid_version", "modsecurity_version", "crs_version", "normalization_version", "files") != nil || m.Version != 1 || m.ID != pin.ID || m.SquidVersion != "7.8" || m.ModSecurityVersion != "3.0.18" || m.CRSVersion != "4.25.2" || m.NormalizationVersion != "web-v1" || len(m.Files) < 1 || len(m.Files) > 1024 {
		return nil, ErrArtifact
	}
	b := &Bundle{root: base, pin: pin, manifest: m, files: make(map[string]ArtifactFile, len(m.Files))}
	var total uint64
	for _, f := range m.Files {
		if !relativeFile(f.Path) || f.Path == "manifest.json" || !validDigest(f.SHA256) || f.Bytes == 0 || uint64(f.Bytes) > 128<<20 {
			return nil, ErrArtifact
		}
		switch f.Kind {
		case "BINARY", "LIBRARY":
		case "RULES", "DATA", "TEMPLATE", "CONFIG":
			if uint64(f.Bytes) > 8<<20 {
				return nil, ErrArtifact
			}
		default:
			return nil, ErrArtifact
		}
		if _, exists := b.files[f.Path]; exists {
			return nil, ErrArtifact
		}
		total += uint64(f.Bytes)
		if total > 256<<20 {
			return nil, ErrArtifact
		}
		name := filepath.Join(base, filepath.FromSlash(f.Path))
		if err = trust(name); err != nil {
			return nil, ErrArtifact
		}
		if err = verifyFile(ctx, name, f); err != nil {
			return nil, err
		}
		b.files[f.Path] = f
	}
	// An include glob must not discover an unpinned extra rule/data file. Walk
	// is bounded by manifest count plus directory overhead, never follows links.
	visited := 0
	err = filepath.WalkDir(base, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || ctx.Err() != nil {
			return ErrArtifact
		}
		visited++
		if visited > 4096 || entry.Type()&os.ModeSymlink != 0 {
			return ErrArtifact
		}
		if trust(name) != nil {
			return ErrArtifact
		}
		if entry.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(base, name)
		if e != nil {
			return ErrArtifact
		}
		rel = filepath.ToSlash(rel)
		if rel == "manifest.json" {
			return nil
		}
		if _, ok := b.files[rel]; !ok {
			return ErrArtifact
		}
		return nil
	})
	if err != nil {
		return nil, ErrArtifact
	}
	return b, nil
}

// Artifact returns only registered file metadata. The private root and manifest
// maps cannot be mutated through a caller's copy. Recheck pins during prepare
// and activation; returning a path is not permission to skip readback.
func (b *Bundle) Artifact(name string) (string, ArtifactFile, error) {
	if b == nil {
		return "", ArtifactFile{}, ErrArtifact
	}
	f, ok := b.files[name]
	if !ok {
		return "", ArtifactFile{}, ErrArtifact
	}
	return filepath.Join(b.root, filepath.FromSlash(name)), f, nil
}
func (b *Bundle) Manifest() BundleManifest {
	m := b.manifest
	m.Files = append([]ArtifactFile(nil), m.Files...)
	return m
}
func (b *Bundle) Verify(ctx context.Context) error {
	if b == nil {
		return ErrArtifact
	}
	_, err := LoadWebBundle(ctx, filepath.Dir(b.root), b.pin)
	return err
}

func readBounded(ctx context.Context, name string, maximum int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, ErrArtifact
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximum {
		return nil, ErrArtifact
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, ErrArtifact
	}
	after, err := f.Stat()
	current, pathErr := os.Lstat(name)
	if err != nil || pathErr != nil || !os.SameFile(info, current) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil, ErrArtifact
	}
	return data, nil
}

func verifyFile(ctx context.Context, name string, expected ArtifactFile) error {
	f, err := os.Open(name)
	if err != nil {
		return ErrArtifact
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || uint64(before.Size()) != uint64(expected.Bytes) {
		return ErrArtifact
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	remaining := int64(expected.Bytes)
	for remaining > 0 {
		if err = ctx.Err(); err != nil {
			return err
		}
		n, e := f.Read(buf[:min(int64(len(buf)), remaining)])
		if n > 0 {
			_, _ = h.Write(buf[:n])
			remaining -= int64(n)
		}
		if e != nil || n == 0 {
			return ErrArtifact
		}
	}
	after, err := f.Stat()
	current, pathErr := os.Lstat(name)
	if err != nil || pathErr != nil || !os.SameFile(before, current) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 {
		return ErrArtifact
	}
	return nil
}

func (f *ArtifactFile) UnmarshalJSON(raw []byte) error {
	type plain ArtifactFile
	var value plain
	if err := gateipc.DecodeWebObject(raw, &value, "path", "sha256", "bytes", "kind"); err != nil {
		return ErrArtifact
	}
	*f = ArtifactFile(value)
	return nil
}

// Keep the JSON schema tied to the private typed manifest rather than allowing
// caller-controlled arbitrary paths/directives to appear in API config.
var _ json.Unmarshaler = (*ArtifactFile)(nil)
