package dataplane

import (
	"fmt"
	"github.com/kltngfw/ngfw/internal/domain"
	"path"
	"strings"
)

const proxyTelemetryOwner = "owner=ngfw-engine web-transport-telemetry=1"

// This table changes observation metadata only. It is independent of policy
// transactions and accepted-generation hashes, like other telemetry plumbing.
func renderProxyTelemetry(parent string, replace bool) (string, error) {
	const prefix = "/sys/fs/cgroup/"
	if !strings.HasPrefix(parent, prefix) || path.Clean(parent) != parent {
		return "", fmt.Errorf("invalid web cgroup parent")
	}
	relative := strings.TrimPrefix(parent, prefix)
	if relative == "" {
		return "", fmt.Errorf("cannot classify the root cgroup")
	}
	for _, r := range relative {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-", r)) {
			return "", fmt.Errorf("invalid cgroup character")
		}
	}
	head := ""
	if replace {
		head = "delete table inet ngfw_web_telemetry\n"
	}
	return head + fmt.Sprintf("table inet ngfw_web_telemetry {\n comment %q\n chain origin { type filter hook output priority -150; policy accept;\n meta l4proto tcp ct direction original socket cgroupv2 level %d %q ct label set ct label | %s\n }\n}\n", proxyTelemetryOwner, strings.Count(relative, "/")+1, relative, domain.ProxyUpstreamLabel), nil
}
