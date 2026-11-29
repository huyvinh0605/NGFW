package netserviceexec

import (
	"context"
	"strings"
	"testing"
)

type serviceRunner struct {
	output string
	calls  int
	result Result
}

func (r *serviceRunner) Run(_ context.Context, c Command) (Result, error) {
	r.calls++
	out := r.result
	out.Stdout = []byte(r.output)
	return out, nil
}

func TestSystemdRejectsFailedOrTruncatedEvidence(t *testing.T) {
	for _, result := range []Result{{ExitCode: 1}, {Truncated: true}, {HadStderr: true}, {Stderr: []byte("incomplete")}} {
		r := &serviceRunner{output: "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=100\nResult=success\n", result: result}
		s := Systemd{Runner: r}
		if _, e := s.Inspect(context.Background(), KeepalivedService); e == nil {
			t.Fatal("incomplete unit status accepted")
		}
		if e := s.Ensure(context.Background(), KeepalivedService, Reload); e == nil {
			t.Fatal("incomplete action accepted")
		}
	}
}
func TestSystemdDistinguishesMissingAndInstalledUnit(t *testing.T) {
	for _, loaded := range []bool{true, false} {
		load := "not-found"
		if loaded {
			load = "loaded"
		}
		r := &serviceRunner{output: "LoadState=" + load + "\nActiveState=inactive\nSubState=dead\nMainPID=0\nResult=success\n"}
		s, e := (Systemd{Runner: r}).Inspect(context.Background(), FRRService)
		if e != nil || s.Loaded != loaded || s.Active {
			t.Fatal(s, e)
		}
	}
	for _, raw := range []string{"ActiveState=active\nMainPID=20\nSubState=running\n", "LoadState=loaded\nLoadState=loaded\nMainPID=0\n"} {
		if _, e := (Systemd{Runner: &serviceRunner{output: raw}}).Inspect(context.Background(), FRRService); e == nil {
			t.Fatal("ambiguous/incomplete unit accepted")
		}
	}
}
func TestProfileManifestCannotBlessArbitraryOrIncompleteProfile(t *testing.T) {
	m := InstalledProfileManifest{Schema: 1, ID: FRRProfileID, Version: "8.4.4-1.1ubuntu6.8", NativeVerified: true, Files: map[string]string{}}
	for _, p := range []string{"/usr/bin/vtysh", "/usr/lib/frr/frr-reload.py", "/usr/lib/frr/zebra", "/usr/lib/frr/bgpd", "/usr/lib/frr/ospfd", "/usr/lib/frr/bfdd", "/etc/frr/daemons", "/etc/systemd/system/frr.service.d/ngfw.conf", "/etc/ngfw/network-services/active/routing/vtysh.conf"} {
		m.Files[p] = strings.Repeat("a", 64)
	}
	if e := validateFRRProfile(m); e != nil {
		t.Fatal(e)
	}
	m.Files["/tmp/operator-command"] = strings.Repeat("b", 64)
	if e := validateFRRProfile(m); e == nil {
		t.Fatal("arbitrary profile file accepted")
	}
	delete(m.Files, "/tmp/operator-command")
	m.NativeVerified = false
	if e := validateFRRProfile(m); e == nil {
		t.Fatal("unproven profile accepted")
	}
}

func TestHAProxyProfileRejectsUnsupportedOrUnprovenInstallation(t *testing.T) {
	m := InstalledProfileManifest{Schema: 1, ID: HAProxyProfileID, Version: "2.8.30-0ubuntu0.24.04.2", NativeVerified: true, Files: map[string]string{"/usr/sbin/haproxy": strings.Repeat("a", 64), "/etc/systemd/system/ngfw-haproxy.service": strings.Repeat("b", 64)}}
	if e := validateHAProxyProfile(m); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*InstalledProfileManifest){func(m *InstalledProfileManifest) { m.NativeVerified = false }, func(m *InstalledProfileManifest) { m.Version = "2.9.1" }, func(m *InstalledProfileManifest) { delete(m.Files, "/etc/systemd/system/ngfw-haproxy.service") }, func(m *InstalledProfileManifest) { m.Files["/tmp/foreign"] = strings.Repeat("a", 64) }} {
		copy := m
		copy.Files = map[string]string{}
		for k, v := range m.Files {
			copy.Files[k] = v
		}
		mutate(&copy)
		if e := validateHAProxyProfile(copy); e == nil {
			t.Fatal("unsupported profile accepted")
		}
	}
}
