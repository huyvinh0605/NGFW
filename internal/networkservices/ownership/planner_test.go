package ownership

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type observer struct {
	snapshot resources.KernelSnapshot
	calls    int
}

func (o *observer) Observe(context.Context) (resources.KernelSnapshot, error) {
	o.calls++
	return o.snapshot, nil
}

type ownershipRig struct {
	old, target domain.Config
	current     dataplane.ActivationSnapshot
	observer    *observer
	planner     *Planner
}

func newOwnershipRig(t *testing.T) *ownershipRig {
	t.Helper()
	r := &ownershipRig{}
	r.old = config.Defaults()
	r.old.Zones = []domain.Zone{{ID: "wan"}, {ID: "mgmt"}}
	r.old.Interfaces = []domain.Interface{{ID: "wan", SystemName: "eth0", Mode: domain.InterfaceL3, ZoneID: "wan", IPv4Addresses: []string{"192.0.2.2/24"}, AdminState: true, MTU: 1500}, {ID: "mgmt", SystemName: "mgmt0", Mode: domain.InterfaceManagement, ZoneID: "mgmt", IPv4Addresses: []string{"192.168.100.1/24"}, AdminState: true, MTU: 1500}}
	r.old.Routes = []domain.Route{{ID: "r1", DestinationCIDR: "198.18.0.0/24", Gateway: "192.0.2.1", InterfaceID: "wan", Enabled: true}}
	r.target = r.old
	r.target.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true, Routing: &domain.RoutingConfig{Enabled: true, RouterID: "192.0.2.2", ZoneID: "wan", ReachablePrefixes: []string{"203.0.113.0/24"}}}
	var e error
	r.current, _, _, e = dataplane.PrepareM3Activation(r.old, 6, dataplane.M2CompileOptions{Epoch: 5})
	if e != nil {
		t.Fatal(e)
	}
	key := resources.RouteKey{Family: 4, Table: 254, Prefix: "198.18.0.0/24", Gateway: "192.0.2.1", IfIndex: 2, Type: 1}
	r.observer = &observer{snapshot: resources.KernelSnapshot{Links: []resources.Link{{Index: 2, Name: "eth0", MTU: 1500, Flags: []string{"UP"}}, {Index: 3, Name: "mgmt0", MTU: 1500, Flags: []string{"UP"}}}, Routes: []resources.Route{{Key: key, Protocol: 4}}, Addresses: []resources.Address{{IfIndex: 2, Prefix: "192.0.2.2/24"}, {IfIndex: 3, Prefix: "192.168.100.1/24"}}}}
	root := t.TempDir()
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	r.planner, e = NewPlanner(PlannerOptions{Observer: r.observer, CurrentSnapshot: func() (dataplane.ActivationSnapshot, bool) { return r.current, true }, Accepted: &state.Journal{Path: filepath.Join(root, "accepted.json")}})
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func (r *ownershipRig) prepare(t *testing.T) ns.OwnershipPlan {
	t.Helper()
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 7)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func enter(t *testing.T, r *ownershipRig, p ns.OwnershipPlan) {
	t.Helper()
	if e := r.planner.Enter(context.Background(), p, false); e != nil {
		t.Fatal(e)
	}
}
func (r *ownershipRig) accept(t *testing.T, p ns.OwnershipPlan) {
	t.Helper()
	before := r.current
	after, _, _, e := dataplane.PrepareNetworkServicesActivation(r.target, 7, dataplane.M2CompileOptions{Epoch: 6})
	if e != nil {
		t.Fatal(e)
	}
	record := state.ActivationRecord{Schema: 1, Phase: "FINALIZED", PreviousGeneration: 6, TargetGeneration: 7, PreviousConfig: r.old, TargetConfig: r.target, PreviousDataplane: before, TargetDataplane: after, Ownership: p, WrittenAt: time.Now().UTC()}
	if e = r.planner.options.Accepted.Save(record); e != nil {
		t.Fatal(e)
	}
	r.current = after
	r.old = r.target
	r.observer.snapshot.Routes[0].Protocol = 200
}

func TestPlannerAdoptionAndCompensationRetainOriginalProtocol(t *testing.T) {
	for _, proto := range []uint8{3, 4} {
		t.Run(string(rune('0'+proto)), func(t *testing.T) {
			r := newOwnershipRig(t)
			r.observer.snapshot.Routes[0].Protocol = proto
			p := r.prepare(t)
			if p.Previous[0].Protocol != proto || p.Target[0].Protocol != 200 || p.Previous[0].Generation != 6 {
				t.Fatal(p)
			}
			enter(t, r, p)
			operations, e := dataplane.PlanNetwork(r.old, r.target)
			if e != nil {
				t.Fatal(e)
			}
			before := copyOperations(operations)
			got, e := r.planner.PreparePlan(context.Background(), r.old, r.target, operations)
			if e != nil || !reflect.DeepEqual(before, operations) || got[len(got)-1].RouteClaim.Protocol != 200 {
				t.Fatal("lost typed intent/aliased caller", e)
			}
			r.observer.snapshot.Routes[0].Protocol = 200
			if e = r.planner.Verify(context.Background(), p.Target); e != nil {
				t.Fatal(e)
			}
			rollback, _ := dataplane.PlanNetwork(r.target, r.old)
			got, e = r.planner.PreparePlan(context.Background(), r.target, r.old, rollback)
			if e != nil || got[len(got)-1].RouteClaim.Protocol != proto {
				t.Fatal("rollback left proto-200 behind", e)
			}
			r.observer.snapshot.Routes[0].Protocol = proto
			if e = r.planner.Verify(context.Background(), p.Previous); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestPlannerDoesNotAdoptByNewCandidateOrProtocol(t *testing.T) {
	for _, kind := range []string{"foreign-protocol", "unproven-200", "new-key-200", "unrelated-200", "different-metric", "duplicate", "multipath", "missing-old", "corrupt-snapshot", "generation", "missing-manifest"} {
		t.Run(kind, func(t *testing.T) {
			r := newOwnershipRig(t)
			switch kind {
			case "foreign-protocol":
				r.observer.snapshot.Routes[0].Protocol = 99
			case "unproven-200":
				r.observer.snapshot.Routes[0].Protocol = 200
			case "new-key-200":
				r.target.Routes = slices.Clone(r.old.Routes)
				r.target.Routes = append(r.target.Routes, domain.Route{ID: "r2", Enabled: true, InterfaceID: "wan", DestinationCIDR: "203.0.113.0/24", Gateway: "192.0.2.1"})
				v := r.observer.snapshot.Routes[0]
				v.Key.Prefix = "203.0.113.0/24"
				v.Protocol = 200
				r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, v)
			case "unrelated-200":
				v := r.observer.snapshot.Routes[0]
				v.Key.Prefix = "198.19.0.0/24"
				v.Protocol = 200
				r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, v)
			case "different-metric":
				r.observer.snapshot.Routes[0].Key.Metric++
			case "duplicate":
				r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, r.observer.snapshot.Routes[0])
			case "multipath":
				r.observer.snapshot.Routes[0].NextHops = []resources.NextHop{{Gateway: "192.0.2.1", Device: "eth0", Weight: 1}}
			case "missing-old":
				r.observer.snapshot.Routes = nil
			case "corrupt-snapshot":
				r.current.ArtifactHash = "bad"
			case "generation":
				r.current.Generation = 7
			case "missing-manifest":
				r.old = r.target
				var e error
				r.current, _, _, e = dataplane.PrepareNetworkServicesActivation(r.old, 6, dataplane.M2CompileOptions{})
				if e != nil {
					t.Fatal(e)
				}
			}
			if _, e := r.planner.Plan(context.Background(), r.old, r.target, 7); e == nil {
				t.Fatal("foreign/unproven route was adopted")
			}
		})
	}
}

func TestPlannerReserveBarrierAndLateForeignCollision(t *testing.T) {
	r := newOwnershipRig(t)
	first := r.prepare(t)
	r.accept(t, first)
	r.target.Routes = append(slices.Clone(r.old.Routes), domain.Route{ID: "r2", Enabled: true, DestinationCIDR: "203.0.113.0/24", Gateway: "192.0.2.1", InterfaceID: "wan"})
	v := r.observer.snapshot.Routes[0]
	v.Key.Prefix = "203.0.113.0/24"
	v.Protocol = 186
	r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, v)
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 8)
	if e != nil {
		t.Fatal(e)
	}
	enter(t, r, p)
	ops, _ := dataplane.PlanNetwork(r.old, r.target)
	if _, e = r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e == nil {
		t.Fatal("mutated before dynamic withdrawal")
	}
	r.observer.snapshot.Routes = r.observer.snapshot.Routes[:1]
	if _, e = r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e != nil {
		t.Fatal(e)
	}
	v.Protocol = 99
	r.observer.snapshot.Routes = append(r.observer.snapshot.Routes, v)
	if _, e = r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e == nil {
		t.Fatal("missed foreign route arriving after preparation")
	}
}

func TestPlannerDisableReturnsToLegacyAndNoLongerNeedsManifest(t *testing.T) {
	r := newOwnershipRig(t)
	p := r.prepare(t)
	r.accept(t, p)
	r.target.NetworkServices = nil
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 8)
	if e != nil {
		t.Fatal(e)
	}
	enter(t, r, p)
	if !p.QuiesceRouting || p.Target[0].Protocol != 3 {
		t.Fatal("disable left a private protocol", p)
	}
	ops, _ := dataplane.PlanNetwork(r.old, r.target)
	got, e := r.planner.PreparePlan(context.Background(), r.old, r.target, ops)
	if e != nil || got[len(got)-1].RouteClaim.Protocol != 3 {
		t.Fatal(e)
	}
	r.observer.snapshot.Routes[0].Protocol = 3
	if e = r.planner.Verify(context.Background(), p.Target); e != nil {
		t.Fatal(e)
	}
	if e = r.planner.Complete(context.Background(), p, false); e != nil {
		t.Fatal(e)
	}
	later := r.target
	later.MaxSessions++
	before := r.observer.calls
	if _, e = r.planner.PreparePlan(context.Background(), r.target, later, nil); e != nil || r.observer.calls != before {
		t.Fatal("steady disabled performed M5 IO", e)
	}
}

func TestPlannerRejectsForgedTypedMutationAndStaleVerification(t *testing.T) {
	r := newOwnershipRig(t)
	p := r.prepare(t)
	enter(t, r, p)
	ops, _ := dataplane.PlanNetwork(r.old, r.target)
	for i := range ops {
		if ops[i].RouteMutation != nil {
			ops[i].RouteMutation.RouteID = "foreign"
		}
	}
	if _, e := r.planner.PreparePlan(context.Background(), r.old, r.target, ops); e == nil {
		t.Fatal("unclaimed typed route mutation")
	}
	bad := slices.Clone(p.Target)
	bad[0].Generation++
	if e := r.planner.Verify(context.Background(), bad); e == nil {
		t.Fatal("unrelated verification claims")
	}
	r.observer.snapshot.Links[0].Index = 8
	if _, e := r.planner.PreparePlan(context.Background(), r.old, r.target, nil); e == nil {
		t.Fatal("ifindex changed under transaction")
	}
}

func TestPlannerEmptyDisabledAndConstructorPerformNoIO(t *testing.T) {
	r := newOwnershipRig(t)
	r.target.NetworkServices = nil
	if _, e := r.planner.PreparePlan(context.Background(), r.old, r.target, nil); e != nil || r.observer.calls != 0 {
		t.Fatal(e)
	}
	if _, e := os.Stat(r.planner.options.Accepted.Path); !os.IsNotExist(e) {
		t.Fatal("constructor wrote manifest")
	}
	if _, e := r.planner.PreparePlan(context.Background(), r.old, domain.Config{NetworkServices: &domain.NetworkServicesConfig{Enabled: true}}, nil); e == nil || !strings.Contains(e.Error(), "not entered") {
		t.Fatal("M5 mutation without WAL", e)
	}
}

func TestPlannerAllowsDynamicReuseAfterStaticHandoff(t *testing.T) {
	r := newOwnershipRig(t)
	first := r.prepare(t)
	r.accept(t, first)
	r.target.Routes = nil
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 8)
	if e != nil {
		t.Fatal(e)
	}
	enter(t, r, p)
	dynamic := r.observer.snapshot.Routes[0]
	dynamic.Protocol = 186
	dynamic.Key.Metric = 20
	r.observer.snapshot.Routes = []resources.Route{dynamic}
	if e = r.planner.Verify(context.Background(), p.Target); e != nil {
		t.Fatal("FRR may reuse a prefix after M1 releases it", e)
	}
}

func TestPlannerFencesUnchangedConfigurationByTargetGeneration(t *testing.T) {
	r := newOwnershipRig(t)
	first := r.prepare(t)
	r.accept(t, first)
	p, e := r.planner.Plan(context.Background(), r.old, r.old, 8)
	if e != nil {
		t.Fatal(e)
	}
	enter(t, r, p)
	ops, _ := dataplane.PlanNetwork(r.old, r.old)
	if _, e = r.planner.PreparePlan(context.Background(), r.old, r.old, ops); e != nil {
		t.Fatal(e)
	}
}

func TestPlannerAllowsDynamicRelearningAfterStaticHandoff(t *testing.T) {
	r := newOwnershipRig(t)
	first := r.prepare(t)
	r.accept(t, first)
	r.target.Routes = nil
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 8)
	if e != nil {
		t.Fatal(e)
	}
	enter(t, r, p)
	// The target FRR guard has released the removed static prefix. A newly
	// learned route is an observed daemon object, not a stale M1 route.
	v := r.observer.snapshot.Routes[0]
	v.Protocol = 188
	v.Key.Metric = 20
	r.observer.snapshot.Routes = []resources.Route{v}
	if e = r.planner.Verify(context.Background(), p.Target); e != nil {
		t.Fatal("legitimate dynamic handoff rejected", e)
	}
	v = r.observer.snapshot.Routes[0]
	v.Protocol = 200
	r.observer.snapshot.Routes = []resources.Route{v}
	if e = r.planner.Verify(context.Background(), p.Target); e == nil {
		t.Fatal("unknown private-protocol route accepted")
	}
}

func TestOwnershipPlanRejectsCorruptClaimsAndConfigBinding(t *testing.T) {
	r := newOwnershipRig(t)
	p := r.prepare(t)
	for _, kind := range []string{"union", "prefix", "protocol", "generation", "digest", "managed"} {
		t.Run(kind, func(t *testing.T) {
			bad := clonePlan(p)
			switch kind {
			case "union":
				bad.Reserved = nil
			case "prefix":
				bad.Target[0].Key.Prefix = "203.0.113.0/24"
				bad.Reserved = append(bad.Reserved, bad.Target[0])
			case "protocol":
				bad.Previous[0].Protocol = 99
			case "generation":
				bad.Target[0].Generation++
			case "digest":
				bad.PreviousDigest = ns.ConfigDigest(r.target)
			case "managed":
				bad.TargetManaged = false
			}
			if e := ns.ValidateOwnershipTransition(bad, r.old, r.target, 6, 7); e == nil {
				t.Fatal("corrupt ownership proof accepted")
			}
		})
	}
}

func TestPublishedRestoreNeedsExactDurableAppliedProof(t *testing.T) {
	r := newOwnershipRig(t)
	knownGood := r.old
	p := r.prepare(t)
	r.accept(t, p)
	w, _, e := r.planner.options.Accepted.Load()
	if e != nil {
		t.Fatal(e)
	}
	w.Phase = "PUBLISHED"
	r.planner.options.Pending = &state.Journal{Path: filepath.Join(filepath.Dir(r.planner.options.Accepted.Path), "activation.json")}
	if e = r.planner.options.Pending.Save(w); e != nil {
		t.Fatal(e)
	}
	if e = r.planner.options.Accepted.Clear(); e != nil {
		t.Fatal(e)
	}
	if _, e = r.planner.Plan(context.Background(), r.old, knownGood, 8); e == nil {
		t.Fatal("ordinary planner adopted unfinalized routes")
	}
	restore, e := r.planner.PlanPublishedRestore(context.Background(), r.old, knownGood, 8)
	if e != nil || restore.Previous[0].Protocol != 200 || restore.Target[0].Protocol != 3 {
		t.Fatal(restore, e)
	}
	w.Phase = "APPLYING"
	if e = r.planner.options.Pending.Save(w); e != nil {
		t.Fatal(e)
	}
	if _, e = r.planner.PlanPublishedRestore(context.Background(), r.old, knownGood, 8); e == nil {
		t.Fatal("unverified partial apply granted ownership")
	}
	w.Phase = "PUBLISHED"
	if e = r.planner.options.Pending.Save(w); e != nil {
		t.Fatal(e)
	}
	r.observer.snapshot.Routes[0].Protocol = 99
	if _, e = r.planner.PlanPublishedRestore(context.Background(), r.old, knownGood, 8); e == nil {
		t.Fatal("foreign route granted ownership")
	}
}

func TestFirstRoutingEnableCanAdoptVerifiedGenerationZero(t *testing.T) {
	r := newOwnershipRig(t)
	var e error
	r.current, _, _, e = dataplane.PrepareM3Activation(r.old, 0, dataplane.M2CompileOptions{})
	if e != nil {
		t.Fatal(e)
	}
	p, e := r.planner.Plan(context.Background(), r.old, r.target, 1)
	if e != nil || p.PreviousGeneration != 0 || p.TargetGeneration != 1 {
		t.Fatal(p, e)
	}
	if e = ns.ValidateOwnershipTransition(p, r.old, r.target, 0, 1); e != nil {
		t.Fatal(e)
	}
}
