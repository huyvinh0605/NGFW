package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestDisabledRoutingAssemblyDoesNotCreateFilesOrNeedNativeDependencies(t *testing.T) {
	root := t.TempDir()
	m, e := config.NewManager(root, config.Defaults())
	if e != nil {
		t.Fatal(e)
	}
	r, e := newRoutingServices(context.Background(), false, root, m, nil, nil, nil, nil, nil)
	if e != nil || r != nil {
		t.Fatal(r, e)
	}
	if _, e = os.Stat(filepath.Join(root, "network-services")); !os.IsNotExist(e) {
		t.Fatal("disabled assembly created resources", e)
	}
}

func TestExplicitRoutingAssemblyDefersNativeExecution(t *testing.T) {
	root := t.TempDir()
	m, e := config.NewManager(root, config.Defaults())
	if e != nil {
		t.Fatal(e)
	}
	n := dataplane.NewNetworkReconciler(dataplane.NewExecIPCommandRunner("/not-executed"))
	// A controller with no applied snapshot is sufficient for construction;
	// all kernel methods remain lazy until a recovered activation is requested.
	c := &dataplane.Controller{}
	apply := func(context.Context, domain.Config, uint64) error { return nil }
	r, e := newRoutingServices(context.Background(), true, root, m, n, c, func(domain.Config) dataplane.M2CompileOptions { return dataplane.M2CompileOptions{} }, apply, apply)
	if e != nil || r == nil || n.Ownership == nil {
		t.Fatal(e)
	}
	if e = r.coordinator.Recover(context.Background(), m.Running(), 0); e != nil {
		t.Fatal(e)
	}
	caps, e := r.reads.NetworkServicesCapabilities(context.Background())
	if e != nil || caps.ConfigMutationTimeoutMS != 0 || caps.ProductionReady {
		t.Fatal("construction granted mutation authority", caps, e)
	}
	if _, e = os.Stat(filepath.Join(root, "network-services")); !os.IsNotExist(e) {
		t.Fatal("lazy assembly created resources", e)
	}
}
