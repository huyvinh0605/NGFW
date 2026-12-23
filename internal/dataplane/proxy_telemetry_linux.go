//go:build linux

package dataplane

import (
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func InstallProxyTransportTelemetry(ctx context.Context, parent string) error {
	if _, err := renderProxyTelemetry(parent, false); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return fmt.Errorf("untrusted web cgroup path")
	}
	var stat unix.Stat_t
	if unix.Stat(parent, &stat) != nil || stat.Uid != 0 || stat.Mode&0022 != 0 || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("untrusted web cgroup ownership")
	}
	var fs unix.Statfs_t
	if unix.Statfs(parent, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("web cgroup is not cgroup v2")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("web telemetry requires engine privilege")
	}
	raw, err := exec.CommandContext(ctx, "nft", "-j", "list", "tables").Output()
	if err != nil {
		return err
	}
	var tables struct {
		NFT []struct {
			Table *struct{ Family, Name string }
		} `json:"nftables"`
	}
	if err = json.Unmarshal(raw, &tables); err != nil {
		return err
	}
	exists := false
	for _, t := range tables.NFT {
		if t.Table != nil && t.Table.Family == "inet" && t.Table.Name == "ngfw_web_telemetry" {
			exists = true
		}
	}
	if exists {
		raw, err = exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", "ngfw_web_telemetry").Output()
		if err != nil {
			return err
		}
		var detail struct {
			NFT []struct {
				Table *struct{ Family, Name, Comment string }
			} `json:"nftables"`
		}
		if err = json.Unmarshal(raw, &detail); err != nil {
			return err
		}
		owned := false
		for _, t := range detail.NFT {
			if t.Table != nil && t.Table.Family == "inet" && t.Table.Name == "ngfw_web_telemetry" && t.Table.Comment == proxyTelemetryOwner {
				owned = true
			}
		}
		if !owned {
			return fmt.Errorf("foreign web telemetry table")
		}
	}
	script, err := renderProxyTelemetry(parent, exists)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("web transport telemetry: %w: %.1000s", err, out)
	}
	return nil
}
