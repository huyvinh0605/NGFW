package netserviceexec

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const HAProxyProfileID = "ubuntu-24.04-haproxy-2.8"
const HAProxyProfileManifest = "/etc/ngfw/network-services/profiles/haproxy.json"

type HAProxyInstalledProfile struct{}

func validateHAProxyProfile(m InstalledProfileManifest) error {
	if m.Schema != 1 || m.ID != HAProxyProfileID || !strings.HasPrefix(m.Version, "2.8.30-") || !m.NativeVerified || len(m.Files) < 2 || len(m.Files) > 16 {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: unsupported HAProxy profile")
	}
	for _, p := range []string{"/usr/sbin/haproxy", "/etc/systemd/system/ngfw-haproxy.service"} {
		if len(m.Files[p]) != 64 {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: incomplete HAProxy profile")
		}
	}
	for p, h := range m.Files {
		if (p != "/usr/sbin/haproxy" && p != "/etc/systemd/system/ngfw-haproxy.service") || len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: invalid HAProxy profile file")
		}
	}
	return nil
}
func (HAProxyInstalledProfile) Verify(ctx context.Context) error {
	raw, e := state.ReadPrivate(HAProxyProfileManifest, 64<<10, true)
	if e != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: HAProxy profile unavailable")
	}
	var m InstalledProfileManifest
	if json.Unmarshal(raw, &m) != nil || validateHAProxyProfile(m) != nil {
		return errors.New("M5_CAPABILITY_UNSUPPORTED: HAProxy profile invalid")
	}
	for p, h := range m.Files {
		if e = ctx.Err(); e != nil {
			return e
		}
		raw, e := readProtected(p, 16<<20)
		if e != nil || state.Digest(raw) != h {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: HAProxy profile drift")
		}
	}
	return nil
}
