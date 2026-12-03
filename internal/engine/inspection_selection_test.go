package engine

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/session"
)

func TestInspectionSelectionUsesCurrentProgramWithoutSharingStorage(t *testing.T) {
	runtime := NewRuntime(nil, m3RuntimeProgram(t), 1, session.RuntimeLimits{})
	tuple := runtimeRecord(1).OriginalTuple
	for _, view := range []connectivity.View{
		connectivity.ViewFromTuple(tuple, "lan", "wan"),
		connectivity.ViewFromTuple(tuple.Reverse(), "wan", "lan"),
	} {
		want := connectivity.SelectInspection(runtime.CurrentProgram(), view)
		got := runtime.inspectionSelection(view)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if len(got.AllowedApps) > 0 {
			got.AllowedApps[0] = "changed"
		}
		if !reflect.DeepEqual(runtime.inspectionSelection(view), want) {
			t.Fatal("consumer changed the installed program")
		}
	}
}

func TestInspectionSelectionIsConsistentDuringActivation(t *testing.T) {
	runtime := NewRuntime(nil, m3RuntimeProgram(t), 1, session.RuntimeLimits{})
	view := connectivity.ViewFromTuple(runtimeRecord(1).OriginalTuple, "lan", "wan")
	if _, _, err := runtime.Store.Apply(runtimeRecord(1), time.Now()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var readers sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				selection := runtime.inspectionSelection(view)
				if selection.Generation > 1 && selection.ProfileID != fmt.Sprintf("ips-%d", selection.Generation) {
					t.Errorf("selection mixed two program generations: %+v", selection)
					return
				}
				runtime.Store.Query(session.SessionFilter{}, session.Page{Number: 1, Size: 10})
			}
		}()
	}
	defer func() { close(done); readers.Wait() }()
	for generation := uint64(2); generation <= 50; generation++ {
		program := m3RuntimeProgram(t)
		for key, selection := range program.Selections {
			selection.Generation = generation
			selection.ProfileID = fmt.Sprintf("ips-%d", generation)
			program.Selections[key] = selection
		}
		if err := runtime.Activate(program, generation, "concurrent inspection selection"); err != nil {
			t.Fatal(err)
		}
	}
}

func BenchmarkM3PolicySelection(b *testing.B) {
	tuple := runtimeRecord(1).OriginalTuple
	view := connectivity.ViewFromTuple(tuple, "lan", "wan")
	for _, count := range []int{1, 32, 256} {
		for _, position := range []int{0, count - 1} {
			config := domain.Config{DefaultDeny: true}
			for i := 0; i < count; i++ {
				match := fmt.Sprintf("tcp:%d", 1000+i)
				if i == position {
					match = "tcp:443"
				}
				config.Policies = append(config.Policies, domain.SecurityPolicy{
					ID: fmt.Sprintf("policy-%d", i), Enabled: true, Priority: i,
					Action: domain.DecisionAllow, Scope: "SESSION", Services: []string{match},
				})
			}
			program, err := connectivity.CompileM3(config, 1)
			if err != nil {
				b.Fatal(err)
			}
			runtime := NewRuntime(nil, program, 1, session.RuntimeLimits{})
			cases := []struct {
				name string
				sel  func(connectivity.View) connectivity.InspectionSelection
			}{
				{"clone", func(view connectivity.View) connectivity.InspectionSelection {
					return connectivity.SelectInspection(runtime.CurrentProgram(), view)
				}},
				{"selection", runtime.inspectionSelection},
			}
			for _, test := range cases {
				b.Run(fmt.Sprintf("%d/rule-%d/%s", count, position, test.name), func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						if selected := test.sel(view); selected.Generation != 1 || selected.PolicyID == "" {
							b.Fatal("workload did not select a policy")
						}
					}
				})
			}
			if count == 1 {
				break
			}
		}
	}
}
