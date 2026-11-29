package keepalived

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type profileFunc func(context.Context) error

func (f profileFunc) Verify(ctx context.Context) error { return f(ctx) }

type runnerFunc func(context.Context, ex.Command) (ex.Result, error)

func (f runnerFunc) Run(ctx context.Context, c ex.Command) (ex.Result, error) { return f(ctx, c) }

func TestPreparationRejectsNativeFailureAndUnavailableHelper(t *testing.T) {
	for _, result := range []ex.Result{{ExitCode: 5}, {Truncated: true}, {HadStderr: true}, {Stdout: []byte("Unknown keyword")}} {
		a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
		calls := 0
		r := runnerFunc(func(ctx context.Context, c ex.Command) (ex.Result, error) {
			calls++
			if c.Tool != ex.Keepalived || c.Phase != ex.Prepare || len(c.Args) != 4 || c.Args[0] != "--config-test" {
				t.Fatal("unexpected mutation command", c)
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded native syntax check")
			}
			return result, nil
		})
		if _, e := PrepareConfig(context.Background(), fixture(), RenderBindings{Generation: 1}, a, r, profileFunc(func(context.Context) error { return nil })); e == nil || calls != 1 {
			t.Fatalf("native failure accepted: %v", e)
		}
	}
	a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "absent"))
	r := runnerFunc(func(context.Context, ex.Command) (ex.Result, error) {
		t.Fatal("ran daemon after profile rejection")
		return ex.Result{}, nil
	})
	if _, e := PrepareConfig(context.Background(), fixture(), RenderBindings{Generation: 1}, a, r, profileFunc(func(context.Context) error { return errors.New("missing helper") })); e == nil {
		t.Fatal("accepted missing helper")
	}
	if _, e := os.Stat(a.Root); !os.IsNotExist(e) {
		t.Fatal("profile failure created state")
	}
}

func TestPreparationOwnsIntentAndDisabledPathDoesNotProbe(t *testing.T) {
	a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
	r := runnerFunc(func(context.Context, ex.Command) (ex.Result, error) { return ex.Result{}, nil })
	p := profileFunc(func(context.Context) error { return nil })
	c := fixture()
	prepared, e := PrepareConfig(context.Background(), c, RenderBindings{Generation: 3}, a, r, p)
	if e != nil {
		t.Fatal(e)
	}
	c.NetworkServices.HA.Groups[0].Addresses[0] = "10.10.0.11/24"
	if _, e := a.Read(prepared.Config); e != nil {
		t.Fatal(e)
	}
	intent, e := a.Read(prepared.Intent)
	if e != nil || len(intent) == 0 {
		t.Fatal(e)
	}
	c.NetworkServices.HA.Enabled = false
	r = runnerFunc(func(context.Context, ex.Command) (ex.Result, error) {
		t.Fatal("disabled target probed daemon")
		return ex.Result{}, nil
	})
	p = profileFunc(func(context.Context) error { t.Fatal("disabled target probed installation"); return nil })
	prepared, e = PrepareConfig(context.Background(), c, RenderBindings{Generation: 4}, a, r, p)
	if e != nil || prepared.Enabled {
		t.Fatal("disabled preflight failed", e)
	}
}

func TestPreparationCancellationDoesNotCreateArtifacts(t *testing.T) {
	a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "absent"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := runnerFunc(func(context.Context, ex.Command) (ex.Result, error) {
		t.Fatal("ran syntax check after cancellation")
		return ex.Result{}, nil
	})
	p := profileFunc(func(context.Context) error { cancel(); return nil })
	if _, e := PrepareConfig(ctx, fixture(), RenderBindings{Generation: 2}, a, r, p); !errors.Is(e, context.Canceled) {
		t.Fatal("missing cancellation", e)
	}
	if _, e := os.Stat(a.Root); !os.IsNotExist(e) {
		t.Fatal("cancellation created state")
	}
}

func TestPreparationUsesOneSnapshotAcrossCallbacks(t *testing.T) {
	c := fixture()
	want := ns.ConfigDigest(c)
	a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
	p := profileFunc(func(context.Context) error {
		c.NetworkServices.HA.Groups[0].Addresses[0] = "10.10.0.11/24"
		c.Interfaces[0].SystemName = "eth3"
		return nil
	})
	r := runnerFunc(func(context.Context, ex.Command) (ex.Result, error) {
		c.NetworkServices.HA.Enabled = false
		return ex.Result{}, nil
	})
	prepared, e := PrepareConfig(context.Background(), c, RenderBindings{Generation: 3}, a, r, p)
	if e != nil {
		t.Fatal(e)
	}
	intent, e := a.Read(prepared.Intent)
	if e != nil || prepared.IntentDigest != want || prepared.IntentDigest != state.Digest(intent) || !prepared.Enabled {
		t.Fatal("intent/digest split across callback mutations", e)
	}
	raw, e := a.Read(prepared.Config)
	if e != nil || !bytes.Contains(raw, []byte("10.10.0.10/24 dev eth1")) || bytes.Contains(intent, []byte("eth3")) {
		t.Fatal("artifact changed across callbacks", e)
	}
}

func TestPreparationPreservesRunnerCancellation(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		a, _ := state.NewArtifactStore(filepath.Join(t.TempDir(), "artifacts"))
		ctx, cancel := context.WithCancel(context.Background())
		r := runnerFunc(func(context.Context, ex.Command) (ex.Result, error) {
			if timeout {
				return ex.Result{}, context.DeadlineExceeded
			}
			cancel()
			return ex.Result{}, nil
		})
		_, e := PrepareConfig(ctx, fixture(), RenderBindings{Generation: 3}, a, r, profileFunc(func(context.Context) error { return nil }))
		cancel()
		want := context.Canceled
		if timeout {
			want = context.DeadlineExceeded
		}
		if !errors.Is(e, want) {
			t.Fatalf("cancellation lost as syntax error: %v", e)
		}
	}
}
