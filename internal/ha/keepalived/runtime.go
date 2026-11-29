package keepalived

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha/readiness"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

const ConfigPath = RuntimeDirectory + "/keepalived.conf"
const DumpPath = RuntimeDirectory + "/dump/keepalived.json"

type ProcessIdentity struct {
	PID        int
	StartTicks uint64
}
type DumpStamp struct {
	Device, Inode               uint64
	Size, ModifiedNS, ChangedNS int64
}
type DumpFile interface {
	Stamp(context.Context) (DumpStamp, error)
	Read(context.Context) ([]byte, DumpStamp, error)
}
type DumpProcess interface {
	Identity() ProcessIdentity
	RequestJSON(context.Context) error
	Alive(context.Context) error
	Close() error
}
type ProcessSource interface {
	Open(context.Context, int) (DumpProcess, error)
}
type RuntimeReader interface {
	Observe(context.Context, domain.Config, ns.Generation) (Observation, error)
}

type Observation struct {
	Identity                ProcessIdentity
	RequestedNS, CapturedNS int64
	ObservedAt              time.Time
	Instances               []InstanceState
	Kernel                  resources.KernelSnapshot
}
type RuntimeOptions struct {
	Services  ex.ServiceManager
	Kernel    resources.KernelObserver
	Clock     ns.Clock
	Dump      DumpFile
	Processes ProcessSource
}
type Runtime struct {
	mu   sync.Mutex
	opts RuntimeOptions
}

func NewRuntime(o RuntimeOptions) (*Runtime, error) {
	if o.Services == nil || o.Kernel == nil || o.Clock == nil || o.Dump == nil || o.Processes == nil {
		return nil, haError("CONSTRUCT", ns.ErrValidation)
	}
	return &Runtime{opts: o}, nil
}

// Observe never opens a world-writable temporary file. The installer provides
// the protected dump mount; process identity is pinned before requesting JSON.
// Two identical completed reads are required after a changed metadata stamp.
func (r *Runtime) Observe(ctx context.Context, c domain.Config, g ns.Generation) (Observation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out Observation
	if !haEnabled(c) || g == 0 {
		return out, haError("STATUS", ns.ErrValidation)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	svc, e := r.opts.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !svc.Loaded || !svc.Active || svc.PID <= 0 {
		return out, haError("STATUS", ns.ErrUnavailable)
	}
	process, e := r.opts.Processes.Open(ctx, svc.PID)
	if e != nil {
		return out, e
	}
	defer process.Close()
	out.Identity = process.Identity()
	if out.Identity.PID != svc.PID || out.Identity.StartTicks == 0 {
		return out, statusError()
	}
	before, e := r.opts.Dump.Stamp(ctx)
	if e != nil {
		return out, e
	}
	out.RequestedNS = r.opts.Clock.BoottimeNS()
	if out.RequestedNS < 0 {
		return out, statusError()
	}
	if e := process.RequestJSON(ctx); e != nil {
		return out, e
	}
	var previous []byte
	var stamp DumpStamp
	for {
		if e := process.Alive(ctx); e != nil {
			return out, e
		}
		raw, current, e := r.opts.Dump.Read(ctx)
		if e != nil {
			var ae *ns.AdapterError
			if !errors.As(e, &ae) || ae.Code != "M5_DUMP_CHANGED" {
				return out, e
			}
			previous = nil // concurrent daemon write: discard both reads
		}
		if current != before && len(raw) > 0 {
			instances, decodeErr := DecodeSnapshot(raw)
			if decodeErr == nil && len(instances) > 0 && previous != nil && stamp == current && bytes.Equal(previous, raw) {
				out.Instances = instances
				break
			}
			previous, stamp = raw, current
		}
		select {
		case <-ctx.Done():
			return out, haError("STATUS", "M5_STATUS_STALE")
		case <-time.After(15 * time.Millisecond):
		}
	}
	out.Kernel, e = r.opts.Kernel.Observe(ctx)
	if e != nil {
		return out, e
	}
	if e = process.Alive(ctx); e != nil {
		return out, e
	}
	after, e := r.opts.Services.Inspect(ctx, ex.KeepalivedService)
	if e != nil || !after.Loaded || !after.Active || after.PID != out.Identity.PID {
		return out, haError("STATUS", "M5_PROCESS_CHANGED")
	}
	out.CapturedNS = r.opts.Clock.BoottimeNS()
	out.ObservedAt = r.opts.Clock.Now().UTC()
	if out.CapturedNS < out.RequestedNS || out.CapturedNS-out.RequestedNS > int64(3*time.Second) {
		return out, haError("STATUS", "M5_STATUS_STALE")
	}
	return out, ctx.Err()
}

func expectedScript(g domain.VRRPGroup, generation ns.Generation) string {
	// v2.2.8 cmd_str quotes each argument in its JSON track_script value.
	return fmt.Sprintf("'%s' '-generation' '%d' '-dependencies' '%s'", readiness.HelperPath, generation, joinDependencies(g))
}
func joinDependencies(g domain.VRRPGroup) string {
	deps := domain.VRRPDependencies(g)
	if len(deps) == 0 {
		return ""
	}
	out := deps[0]
	for _, d := range deps[1:] {
		out += "," + d
	}
	return out
}

// MapStatus proves installed intent separately from elected role. A fresh
// FAULT/INIT with no VIP can be Applied while legitimately non-operational.
// No wall-clock transition is fabricated from the daemon's numeric timer.
func MapStatus(c domain.Config, g ns.Generation, o Observation, clock ns.Clock) (domain.HAStatus, error) {
	out := domain.HAStatus{Groups: []domain.VRRPGroupStatus{}, Subsystem: domain.SubsystemStatus{State: "DISABLED"}}
	if !haEnabled(c) {
		return out, nil
	}
	if clock == nil {
		return out, statusError()
	}
	now := clock.BoottimeNS()
	if g == 0 || o.Identity.PID <= 0 || o.Identity.StartTicks == 0 || o.RequestedNS < 0 || o.CapturedNS < o.RequestedNS || now < o.CapturedNS || now-o.RequestedNS > int64(3*time.Second) || o.ObservedAt.IsZero() || len(o.Kernel.Links) > 4096 || len(o.Kernel.Addresses) > 4096 {
		return out, statusError()
	}
	groups := c.NetworkServices.HA.Groups
	if len(o.Instances) != len(groups) {
		return out, statusError()
	}
	byID := map[string]InstanceState{}
	interfaces := map[string]domain.Interface{}
	links := map[string]int{}
	for _, i := range c.Interfaces {
		interfaces[i.ID] = i
	}
	for _, link := range o.Kernel.Links {
		if links[link.Name] != 0 {
			return out, statusError()
		}
		links[link.Name] = link.Index
	}
	for _, instance := range o.Instances {
		if _, ok := byID[instance.ID]; ok {
			return out, statusError()
		}
		byID[instance.ID] = instance
	}
	out.Subsystem = domain.SubsystemStatus{Configured: true, Reachable: true, Applied: true, Operational: true, State: "HEALTHY"}
	for _, group := range groups {
		i := interfaces[group.InterfaceID]
		actual, ok := byID[group.ID]
		priority := group.Priority
		if priority == 0 {
			priority = 100
		}
		want := slices.Clone(group.Addresses)
		have := slices.Clone(actual.VIPs)
		sort.Strings(want)
		sort.Strings(have)
		if !ok || links[i.SystemName] <= 0 || actual.Interface != i.SystemName || actual.VRID != group.VRID || actual.Version != 3 || actual.BasePriority != priority || actual.EffectivePriority != priority || !slices.Equal(want, have) || len(actual.TrackScripts) != 1 || actual.TrackScripts[0] != expectedScript(group, g) {
			return out, haError("VERIFY", "M5_INTENT_NOT_APPLIED")
		}
		present := 0
		for _, vip := range want {
			p, e := netip.ParsePrefix(vip)
			if e != nil {
				return out, statusError()
			}
			for _, address := range o.Kernel.Addresses {
				observed, e := netip.ParsePrefix(address.Prefix)
				if e == nil && observed.Addr() == p.Addr() {
					if address.IfIndex != links[i.SystemName] || observed != p {
						return out, statusError()
					}
					present++
				}
			}
		}
		master := actual.State == StateMaster
		if (master && (!actual.VIPSet || present != len(want))) || (!master && (actual.VIPSet || present != 0)) {
			return out, haError("VERIFY", "M5_VIP_STATE_MISMATCH")
		}
		if actual.State != StateMaster && actual.State != StateBackup {
			out.Subsystem.Operational = false
			out.Subsystem.State = "DEGRADED"
			out.Subsystem.ReasonCode = "VRRP_NOT_OPERATIONAL"
		}
		out.Groups = append(out.Groups, domain.VRRPGroupStatus{NetworkStatusRecord: domain.NetworkStatusRecord{ID: group.ID, Generation: uint64(g), ObservedAt: o.ObservedAt}, InterfaceID: group.InterfaceID, State: string(actual.State), VRID: actual.VRID, Priority: actual.EffectivePriority, Addresses: want, VIPPresent: master, EvidenceSource: "JSON_V2_KERNEL"})
	}
	return out, nil
}

func haEnabled(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.HA != nil && c.NetworkServices.HA.Enabled
}
func haError(phase, code string) error {
	return &ns.AdapterError{Subsystem: "ha", Phase: phase, Code: code}
}

// FileReadinessGate verifies an explicit unready record for the transaction.
// It does not publish readiness or depend on the API process.
type FileReadinessGate struct {
	Clock  ns.Clock
	BootID func() (string, error)
}

func (f FileReadinessGate) VerifyUnready(ctx context.Context, g ns.Generation) error {
	if f.Clock == nil || f.BootID == nil || g == 0 {
		return haError("READINESS", ns.ErrValidation)
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	r, e := readiness.ReadRecord(readiness.Path)
	if e != nil {
		return e
	}
	boot, e := f.BootID()
	now := f.Clock.BoottimeNS()
	if e != nil || r.Ready || r.Generation != g || r.BootID != boot || now < r.MonotonicNS || now-r.MonotonicNS > int64(readiness.MaxAge) {
		return haError("READINESS", "M5_NOT_QUIESCED")
	}
	return ctx.Err()
}

// Interface assertions keep production implementations out of callers.
var _ RuntimeReader = (*Runtime)(nil)
