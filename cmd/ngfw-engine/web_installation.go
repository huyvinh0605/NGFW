package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	web "github.com/kltngfw/ngfw/internal/webinspection/runtime"
)

// This manifest lives on the appliance and contains deployment paths, public
// binary hashes and limits. API configuration cannot set privileged paths.
type webInstallation struct {
	TLS          *web.SquidTLSIdentity   `json:"tls,omitempty"`
	Version      uint16                  `json:"version"`
	BundleRoot   string                  `json:"bundle_root"`
	Bundle       web.BundlePin           `json:"bundle"`
	StageRoot    string                  `json:"stage_root"`
	SocketRoot   string                  `json:"socket_root"`
	CgroupParent string                  `json:"cgroup_parent"`
	DaemonPath   string                  `json:"daemon_path"`
	DaemonSHA256 string                  `json:"daemon_sha256"`
	Daemon       web.ProcessLimits       `json:"daemon"`
	Squid        web.ProcessLimits       `json:"squid"`
	Native       web.ProcessLimits       `json:"native"`
	Capacity     web.WorkerCapacityUsage `json:"capacity"`
	Start        web.SquidStartConfig    `json:"squid_start"`
	Internal     netip.AddrPort          `json:"internal_listener"`
}

func installWebActivation(path, stateDir, gate string, s *engine.RuntimeServiceAdapter) (*engine.WebActivation, error) {
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || gate == "" || s == nil {
		return nil, domain.ErrWebUnavailable
	}
	data, err := state.ReadPrivate(path, 32<<10, true)
	if err != nil {
		return nil, err
	}
	var i webInstallation
	fields := []string{"version", "bundle_root", "bundle", "stage_root", "socket_root", "cgroup_parent", "daemon_path", "daemon_sha256", "daemon", "squid", "native", "capacity", "squid_start", "internal_listener"}
	var version struct {
		Version uint16 `json:"version"`
	}
	if json.Unmarshal(data, &version) != nil {
		return nil, domain.ErrWebConflict
	}
	if version.Version == 2 {
		fields = append(fields, "tls")
	}
	if err = gateipc.DecodeWebObject(data, &i, fields...); err != nil {
		return nil, err
	}
	if (i.Version != 1 && i.Version != 2) || i.Version == 2 && i.TLS == nil || i.Start.UID == 0 || i.Start.GID == 0 || i.Start.NamespaceInode == 0 || i.Internal.Addr() != netip.MustParseAddr("127.0.0.1") || i.Internal.Port() == 0 || i.Daemon.Validate() != nil || i.Squid.Validate() != nil || i.Native.Validate() != nil {
		return nil, domain.ErrWebUnavailable
	}
	cap, err := web.NewWorkerCapacity(i.Capacity)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := dataplane.InstallProxyTransportTelemetry(ctx, i.CgroupParent); err != nil {
		// Telemetry failure must not disable WAF or hide unverified sessions.
		slog.Warn("proxy transport classification unavailable; auxiliary sessions remain visible", "error", err)
	}
	return s.InstallWebActivation(engine.WebDeployment{StateDir: stateDir, BundleRoot: i.BundleRoot, StageRoot: i.StageRoot, SocketRoot: i.SocketRoot, CgroupParent: i.CgroupParent, GateSocket: gate, Bundle: i.Bundle, DaemonPath: i.DaemonPath, DaemonSHA256: i.DaemonSHA256, Daemon: i.Daemon, Squid: i.Squid, Native: i.Native, Capacity: cap, Start: i.Start, Internal: i.Internal, TLS: i.TLS})
}

func shutdownWebActivation(a *engine.WebActivation) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.Shutdown(ctx)
}
