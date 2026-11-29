package keepalived

import (
	"context"
	"errors"
	"testing"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

func TestStatusSeparatesInstalledConfigFromVRRPRole(t *testing.T) {
	c := fixture()
	clock := &testClock{boot: 100}
	for _, role := range []VRRPState{StateMaster, StateBackup, StateFault, StateInit, StateStop} {
		o := validObservation(c, 7, role, clock)
		s, e := MapStatus(c, 7, o, clock)
		if e != nil || !s.Subsystem.Applied || s.Groups[0].State != string(role) || s.Groups[0].LastTransition != nil {
			t.Fatal(role, s, e)
		}
		if s.Subsystem.Operational != (role == StateMaster || role == StateBackup) || s.Groups[0].VIPPresent != (role == StateMaster) {
			t.Fatal(role, s)
		}
	}
	for _, mutate := range []func(*Observation){
		func(o *Observation) { o.Identity.StartTicks = 0 },
		func(o *Observation) { o.RequestedNS = -1 },
		func(o *Observation) { o.RequestedNS -= int64(4 * time.Second) },
		func(o *Observation) { o.Instances[0].TrackScripts = nil },
		func(o *Observation) {
			o.Instances[0].TrackScripts[0] = expectedScript(c.NetworkServices.HA.Groups[0], 6)
		},
		func(o *Observation) { o.Instances[0].BasePriority = 200 },
		func(o *Observation) { o.Instances[0].Interface = "eth9" },
		func(o *Observation) { o.Kernel.Addresses = nil },
		func(o *Observation) { o.Kernel.Addresses[0].IfIndex = 99 },
		func(o *Observation) { o.Kernel.Addresses[0].Prefix = "10.10.0.10/32" },
		func(o *Observation) { o.Instances[0].State = StateBackup },
		func(o *Observation) { o.Instances = append(o.Instances, o.Instances[0]) },
	} {
		o := validObservation(c, 7, StateMaster, clock)
		mutate(&o)
		if s, e := MapStatus(c, 7, o, clock); e == nil {
			t.Fatal("unverified runtime accepted", s)
		}
	}
}

type fakeDump struct {
	calls   int
	stale   bool
	damaged bool
	race    bool
}

func (f *fakeDump) Stamp(context.Context) (DumpStamp, error) {
	return DumpStamp{Inode: 1, ModifiedNS: 1}, nil
}
func (f *fakeDump) Read(context.Context) ([]byte, DumpStamp, error) {
	f.calls++
	if f.race && f.calls == 1 {
		return nil, DumpStamp{}, haError("STATUS", "M5_DUMP_CHANGED")
	}
	s := DumpStamp{Inode: 1, ModifiedNS: 2}
	if f.stale {
		s.ModifiedNS = 1
	}
	if f.damaged {
		return []byte(`{"vrrp":`), s, nil
	}
	return []byte(nativeSnapshot), s, nil
}

type fakeProcess struct {
	closed, dead bool
	signaled     int
}

func (f *fakeProcess) Identity() ProcessIdentity { return ProcessIdentity{PID: 100, StartTicks: 50} }
func (f *fakeProcess) Alive(context.Context) error {
	if f.dead {
		return errors.New("exited")
	}
	return nil
}
func (f *fakeProcess) RequestJSON(context.Context) error { f.signaled++; return nil }
func (f *fakeProcess) Close() error                      { f.closed = true; return nil }

type fakeSource struct{ process *fakeProcess }

func (f fakeSource) Open(context.Context, int) (DumpProcess, error) { return f.process, nil }

func TestRuntimeRequiresFreshCompletedDumpAndPinnedLiveProcess(t *testing.T) {
	for _, kind := range []string{"fresh", "write-race", "stale", "malformed", "exited"} {
		t.Run(kind, func(t *testing.T) {
			h := newHarness(t)
			h.services.state.Active = true
			h.services.state.PID = 100
			d := &fakeDump{stale: kind == "stale", damaged: kind == "malformed", race: kind == "write-race"}
			p := &fakeProcess{dead: kind == "exited"}
			r, e := NewRuntime(RuntimeOptions{Services: h.services, Kernel: h.kernel, Clock: h.clock, Dump: d, Processes: fakeSource{p}})
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
			defer cancel()
			o, e := r.Observe(ctx, fixture(), 4)
			if kind == "fresh" || kind == "write-race" {
				if e != nil || len(o.Instances) != 1 || p.signaled != 1 {
					t.Fatal(o, e)
				}
			} else if e == nil {
				t.Fatal("untrusted dump accepted", kind)
			}
			if !p.closed {
				t.Fatal("pidfd leaked")
			}
		})
	}
}

func TestRuntimeRejectsServicePIDChangeDuringObservation(t *testing.T) {
	h := newHarness(t)
	h.services.state.Active = true
	h.services.state.PID = 100
	r, _ := NewRuntime(RuntimeOptions{Services: h.services, Kernel: kernelFunc(func(context.Context) (resources.KernelSnapshot, error) {
		h.services.state.PID = 101
		return h.kernel.snapshot, nil
	}), Clock: h.clock, Dump: &fakeDump{}, Processes: fakeSource{&fakeProcess{}}})
	if _, e := r.Observe(context.Background(), fixture(), ns.Generation(4)); e == nil {
		t.Fatal("service changed during read")
	}
}

type kernelFunc func(context.Context) (resources.KernelSnapshot, error)

func (f kernelFunc) Observe(ctx context.Context) (resources.KernelSnapshot, error) { return f(ctx) }
