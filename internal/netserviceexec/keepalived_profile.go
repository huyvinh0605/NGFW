package netserviceexec

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/ha/readiness"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const KeepalivedProfileID = "ubuntu-24.04-keepalived-2.2.8"
const KeepalivedProfileManifest = "/etc/ngfw/network-services/profiles/keepalived.json"
const KeepalivedPreflightUnit = "/etc/systemd/system/ngfw-keepalived-preflight@.service"

// KeepalivedInstalledProfile is invoked before every enabled prepare. The
// lifecycle adapter must repeat it before start/reload. An absent helper must reject the
// operation: Keepalived itself can silently remove an unusable tracking script.
type KeepalivedInstalledProfile struct{ SystemdPreflight bool }

func validateKeepalivedProfile(m InstalledProfileManifest) error {
	if m.Schema != 1 || m.ID != KeepalivedProfileID || m.Version != "1:2.2.8-1build2" || !m.NativeVerified || (len(m.Files) != 3 && len(m.Files) != 4) {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: unsupported Keepalived profile")
	}
	paths := []string{"/usr/sbin/keepalived", "/etc/systemd/system/ngfw-keepalived.service", readiness.HelperPath}
	if len(m.Files) == 4 {
		paths = append(paths, KeepalivedPreflightUnit)
	}
	for _, p := range paths {
		h := m.Files[p]
		if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: incomplete Keepalived profile")
		}
	}
	return nil
}

func (p KeepalivedInstalledProfile) Verify(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	raw, e := state.ReadPrivate(KeepalivedProfileManifest, 64<<10, true)
	if e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived profile unavailable")
	}
	var m InstalledProfileManifest
	if json.Unmarshal(raw, &m) != nil || validateKeepalivedProfile(m) != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived profile invalid")
	}
	if p.SystemdPreflight && m.Files[KeepalivedPreflightUnit] == "" {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived preflight unit not verified")
	}
	for p, h := range m.Files {
		if e := ctx.Err(); e != nil {
			return e
		}
		raw, e := readProtected(p, 16<<20)
		if e != nil || state.Digest(raw) != h {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived profile drift")
		}
	}
	if verifyExecutable(readiness.HelperPath) != nil || verifyExecutable("/usr/sbin/keepalived") != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived executable unavailable")
	}
	// The profile requires local fixed service accounts. Read bounded protected
	// files instead of invoking a possibly network-backed NSS lookup here.
	passwd, e := readProtected("/etc/passwd", 1<<20)
	if e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: HA account unavailable")
	}
	groups, e := readProtected("/etc/group", 1<<20)
	if e != nil || validateHAAccount(passwd, groups) != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: unprivileged HA account unavailable")
	}
	// The fixed installer profile makes the root-owned helper public executable.
	// Hashes alone would miss chmod/chown and traversal failures for ngfw-ha.
	info, e := os.Lstat(readiness.HelperPath)
	if e != nil || info.Mode().Perm() != 0755 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: HA helper permissions")
	}
	for p := filepath.Dir(readiness.HelperPath); ; p = filepath.Dir(p) {
		i, e := os.Lstat(p)
		// The pinned public executable prefix requires traversal in every DAC
		// class. Other-execute alone is insufficient for a matching group with
		// no group-execute permission (for example root:ngfw-ha mode 0701).
		if e != nil || !i.IsDir() || i.Mode().Perm()&0111 != 0111 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: HA helper path inaccessible")
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	return nil
}

func validateHAAccount(passwd, groups []byte) error {
	var uid, gid, groupID uint64
	users, matchingGroups := 0, 0
	for _, line := range strings.Split(string(passwd), "\n") {
		if !strings.HasPrefix(line, "ngfw-ha:") {
			continue
		}
		users++
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return errors.New("invalid local HA user")
		}
		var ue, ge error
		uid, ue = strconv.ParseUint(fields[2], 10, 32)
		gid, ge = strconv.ParseUint(fields[3], 10, 32)
		if ue != nil || ge != nil {
			return errors.New("invalid local HA uid/gid")
		}
	}
	for _, line := range strings.Split(string(groups), "\n") {
		if !strings.HasPrefix(line, "ngfw-ha:") {
			continue
		}
		matchingGroups++
		fields := strings.Split(line, ":")
		if len(fields) != 4 {
			return errors.New("invalid local HA group")
		}
		var e error
		groupID, e = strconv.ParseUint(fields[2], 10, 32)
		if e != nil {
			return e
		}
	}
	if users != 1 || matchingGroups != 1 || uid == 0 || gid == 0 || gid != groupID {
		return errors.New("invalid local HA account identity")
	}
	return nil
}
