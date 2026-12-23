package runtime

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/gate"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// SupervisorBootstrap is local control-plane input over an inherited,
// authenticated Unix socket. It is never accepted through management/HTTP.
// The parent owns the prebound listener paths and staged profile files. It must
// reserve capacity across active/staged daemon processes before spawning one.
type SupervisorBootstrap struct {
	Version        uint16                  `json:"version"`
	Parent         completion.PeerIdentity `json:"parent"`
	Control        ControlPreparation      `json:"control"`
	BundleRoot     string                  `json:"bundle_root"`
	Bundle         BundlePin               `json:"bundle"`
	StageRoot      string                  `json:"stage_root"`
	SocketRoot     string                  `json:"socket_root"`
	CgroupParent   string                  `json:"cgroup_parent"`
	GateSocket     string                  `json:"gate_socket"`
	Capacity       WorkerCapacityUsage     `json:"capacity"`
	HTTP           SquidHTTPConfig         `json:"http"`
	SquidStart     SquidStartConfig        `json:"squid_start"`
	SquidResources ProcessLimits           `json:"squid_resources"`
	Native         BootstrapProfiles       `json:"native"`
	Body           body.BudgetLimits       `json:"body"`
	Services       BootstrapServices       `json:"services"`
}

type BootstrapProfile struct {
	Profile   domain.WebProfile `json:"profile"`
	RulesFile string            `json:"rules_file"`
	Limits    waf.WorkerLimits  `json:"limits"`
	Resources ProcessLimits     `json:"resources"`
	Count     int               `json:"count"`
}
type BootstrapProfiles []BootstrapProfile

func (p *BootstrapProfiles) UnmarshalJSON(raw []byte) error {
	v, err := gateipc.DecodeWebArray[BootstrapProfile](raw, 16)
	if err != nil {
		return ErrResource
	}
	*p = v
	return nil
}

type BootstrapServices struct {
	Connections, Requests, Workers, Pending int
	NativePending                           int
	NativeTimeoutMS, RequestTimeoutMS       int
	StartupTimeoutMS                        int
	Limits                                  icap.Limits
}

func (b SupervisorBootstrap) Validate() error {
	p := b.Parent
	if b.Version != 1 || p.PID < 1 || p.UID != 0 || p.StartTicks == 0 || p.BootID == "" || b.Control.Runtime.Validate() != nil || b.HTTP.Runtime != b.Control.Runtime || b.SquidStart.UID == 0 || b.SquidStart.GID == 0 || b.SquidStart.NamespaceInode == 0 || b.SquidResources.Validate() != nil || !validID(b.Bundle.ID) || !validDigest(b.Bundle.ManifestSHA256) || len(b.Native) < 1 || len(b.Native) > 16 {
		return ErrResource
	}
	for _, path := range []string{b.BundleRoot, b.StageRoot, b.SocketRoot, b.CgroupParent, b.GateSocket} {
		if !squidPath(path) {
			return ErrResource
		}
	}
	s := b.Services
	if len(b.GateSocket) > 107 || len(b.SocketRoot) > 50 || s.Connections < 1 || s.Connections > 4096 || s.Requests < 1 || s.Requests > 128 || s.Workers < 1 || s.Workers > 128 || s.Pending < 0 || s.Pending > 128 || s.NativePending < 0 || s.NativePending > 128 || s.NativeTimeoutMS < 1 || s.NativeTimeoutMS > 10000 || s.RequestTimeoutMS < 1 || s.RequestTimeoutMS > 30000 || s.StartupTimeoutMS < 1000 || s.StartupTimeoutMS > 30000 {
		return ErrResource
	}
	if _, err := NewWorkerCapacity(b.Capacity); err != nil {
		return err
	}
	if _, err := body.NewBudget(b.Body); err != nil {
		return err
	}
	count := 0
	required := WorkerCapacityUsage{Workers: 1, MemoryBytes: b.SquidResources.MemoryBytes, PIDs: uint64(b.SquidResources.PIDs)}
	for _, n := range b.Native {
		if !squidPath(n.RulesFile) || n.Count < 1 || n.Count > 16 || n.Resources.Validate() != nil {
			return ErrResource
		}
		count += n.Count
		required.Workers += uint32(n.Count)
		required.MemoryBytes += uint64(n.Count) * n.Resources.MemoryBytes
		required.PIDs += uint64(n.Count) * uint64(n.Resources.PIDs)
	}
	// Reject an impossible stage before bundle I/O or process creation. The
	// later atomic reservation still decides admission against concurrent use.
	if count > 16 || required.Workers > b.Capacity.Workers || required.MemoryBytes > b.Capacity.MemoryBytes || required.PIDs > b.Capacity.PIDs {
		return ErrResource
	}
	return nil
}

func ReadSupervisorBootstrap(r io.Reader) (SupervisorBootstrap, error) {
	raw, err := gateipc.ReadWebFrame(r)
	if err != nil {
		return SupervisorBootstrap{}, ErrResource
	}
	var b SupervisorBootstrap
	if gateipc.DecodeWebObject(raw, &b, "version", "parent", "control", "bundle_root", "bundle", "stage_root", "socket_root", "cgroup_parent", "gate_socket", "capacity", "http", "squid_start", "squid_resources", "native", "body", "services") != nil || b.Validate() != nil {
		return SupervisorBootstrap{}, ErrResource
	}
	return b, nil
}

// PrepareBootstrap reuses bundle/profile validation and the existing owners.
// There is no separate rules writer, policy cache or session tracker here.
// Listener Close ownership follows PrepareSupervisor's non-nil-handle rule.
func PrepareBootstrap(ctx, lifetime context.Context, b SupervisorBootstrap, u *net.UnixListener, l *net.TCPListener, capacity *WorkerCapacity) (*Supervisor, error) {
	if ctx == nil || b.Validate() != nil || capacity == nil {
		return nil, ErrResource
	}
	bundle, err := LoadWebBundle(ctx, b.BundleRoot, b.Bundle)
	if err != nil {
		return nil, err
	}
	budget, err := body.NewBudget(b.Body)
	if err != nil {
		return nil, err
	}
	client, err := gate.NewClient(b.GateSocket, b.Control.Runtime, func(c *net.UnixConn) error { return completion.AuthenticatePeer(c, b.Parent) }, b.Services.Workers)
	if err != nil {
		return nil, err
	}
	_, lib, err := bundle.Artifact("lib/libmodsecurity.so.3")
	if err != nil {
		return nil, err
	}
	startup := time.Duration(b.Services.StartupTimeoutMS) * time.Millisecond
	c := SupervisorConfig{Control: b.Control, Squid: SquidPreparationConfig{Bundle: bundle, HTTP: b.HTTP, StageRoot: b.StageRoot, CgroupParent: b.CgroupParent, Resources: b.SquidResources, Capacity: capacity, Timeout: startup}, Start: b.SquidStart, Pending: b.Services.NativePending}
	for _, n := range b.Native {
		profile, err := RenderNativeProfile(bundle, n.Profile, n.Limits)
		if err != nil {
			return nil, err
		}
		c.Native = append(c.Native, WorkerLaunchConfig{Bundle: bundle, BinaryName: "bin/ngfw-web-worker", LibraryName: "lib/libmodsecurity.so.3", Profile: profile, RulesFile: n.RulesFile, SocketRoot: b.SocketRoot, CgroupParent: b.CgroupParent, UID: b.SquidStart.UID, GID: b.SquidStart.GID, Count: n.Count, Artifacts: waf.ArtifactIdentity{RuntimeEpoch: b.Control.Runtime.RuntimeEpoch, ProfileDigest: profile.ProfileDigest, RulesDigest: profile.RulesDigest, LibraryDigest: lib.SHA256, LibraryVersion: "3.0.18"}, Limits: n.Limits, Resources: n.Resources, Capacity: capacity, StartupTimeout: startup})
		c.NativeWorkers += n.Count
	}
	s := b.Services
	c.Services = RequestServicesConfig{Runtime: b.Control.Runtime, Gate: client, Budget: budget, Connections: s.Connections, Requests: s.Requests, Workers: s.Workers, Pending: s.Pending, NativeTimeout: time.Duration(s.NativeTimeoutMS) * time.Millisecond, RequestTimeout: time.Duration(s.RequestTimeoutMS) * time.Millisecond, Tag: b.Bundle.ManifestSHA256, Limits: s.Limits, Bridge: u, ICAP: l}
	return PrepareSupervisor(ctx, lifetime, c)
}
