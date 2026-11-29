package netserviceexec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const FRRProfileID = "ubuntu-24.04-frr-8.4.4"
const FRRProfileManifest = "/etc/ngfw/network-services/profiles/frr.json"

// The installer writes this only after the signed package/native profile proof.
// Candidate/API cannot choose paths, versions, units or bless its own profile.
type InstalledProfileManifest struct {
	Schema         uint16            `json:"schema"`
	ID             string            `json:"id"`
	Version        string            `json:"version"`
	NativeVerified bool              `json:"native_verified"`
	Files          map[string]string `json:"files"`
}
type FRRInstalledProfile struct{}

func (FRRInstalledProfile) Verify(ctx context.Context) error {
	raw, e := state.ReadPrivate(FRRProfileManifest, 64<<10, true)
	if e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: installed FRR profile unavailable")
	}
	var m InstalledProfileManifest
	if e = json.Unmarshal(raw, &m); e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: installed FRR profile invalid")
	}
	if e = validateFRRProfile(m); e != nil {
		return e
	}
	for path, want := range m.Files {
		if e = ctx.Err(); e != nil {
			return e
		}
		data, e := readProtected(path, 16<<20)
		if e != nil || state.Digest(data) != want {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: installed FRR profile drift")
		}
	}
	return nil
}
func validateFRRProfile(m InstalledProfileManifest) error {
	if m.Schema != 1 || m.ID != FRRProfileID || !strings.HasPrefix(m.Version, "8.4.4-") || !m.NativeVerified || len(m.Files) < 9 || len(m.Files) > 32 {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: unsupported FRR profile")
	}
	required := []string{"/usr/bin/vtysh", "/usr/lib/frr/frr-reload.py", "/usr/lib/frr/zebra", "/usr/lib/frr/bgpd", "/usr/lib/frr/ospfd", "/usr/lib/frr/bfdd", "/etc/frr/daemons", "/etc/systemd/system/frr.service.d/ngfw.conf", "/etc/ngfw/network-services/active/routing/vtysh.conf"}
	for _, p := range required {
		if len(m.Files[p]) != 64 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: incomplete FRR profile")
		}
	}
	for p, hash := range m.Files {
		if !path.IsAbs(p) || path.Clean(p) != p || len(hash) != 64 || strings.Trim(hash, "0123456789abcdef") != "" {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: invalid FRR profile file")
		}
		if !(strings.HasPrefix(p, "/usr/lib/") || p == "/usr/bin/vtysh" || strings.HasPrefix(p, "/etc/frr/") || strings.HasPrefix(p, "/etc/systemd/system/frr.service.d/") || strings.HasPrefix(p, "/etc/ngfw/network-services/")) {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: unexpected FRR profile path")
		}
	}
	return nil
}
func readProtected(path string, limit int64) ([]byte, error) {
	if e := state.CheckPrivateTree(filepath.Dir(path), true); e != nil {
		return nil, e
	}
	before, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Size() > limit || !protectedFileOwner(before) {
		return nil, errors.New("M5_RESOURCE_CONFLICT: unsafe installed file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) {
		return nil, errors.New("M5_RESOURCE_CONFLICT: installed file replaced")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("M5_OUTPUT_LIMIT: installed file")
	}
	return raw, nil
}
