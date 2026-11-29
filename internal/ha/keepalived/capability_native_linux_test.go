//go:build linux

package keepalived

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
)

func TestNativeKeepalivedCapabilityChild(t *testing.T) {
	text := os.Getenv("NGFW_M5_HA_CAP_PID")
	if text == "" {
		t.Skip("explicit capability child only")
	}
	pid, e := strconv.Atoi(text)
	if e != nil || pid <= 0 {
		t.Fatal("invalid lab PID")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, e := os.Readlink("/proc/self/ns/" + kind)
		expected := os.Getenv("NGFW_M5_CAP_" + strings.ToUpper(kind) + "_SELF")
		host := os.Getenv("NGFW_M5_CAP_" + strings.ToUpper(kind) + "_HOST")
		if e != nil || host == "" || self != expected || self == host {
			t.Fatal("refusing host namespace")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, e := os.ReadFile("/proc/self/status")
	if e != nil {
		t.Fatal(e)
	}
	caps := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && strings.HasPrefix(parts[0], "Cap") {
			caps[strings.TrimSuffix(parts[0], ":")] = parts[1]
		}
	}
	for _, key := range []string{"CapEff", "CapPrm", "CapBnd", "CapAmb"} {
		n, e := strconv.ParseUint(caps[key], 16, 64)
		if e != nil || n != 1<<12 {
			t.Fatal("child does not model NET_ADMIN-only engine", caps)
		}
	}
	group, e := processCGroup(pid)
	if e != nil {
		t.Fatal(e)
	}
	services := &testServices{state: ex.ServiceState{Loaded: true, Active: true, PID: pid, CGroup: group}}
	runner := runnerFunc(func(ctx context.Context, c ex.Command) (ex.Result, error) {
		cmd := exec.CommandContext(ctx, "/usr/sbin/keepalived", c.Args...)
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		e := cmd.Run()
		r := ex.Result{Stdout: out.Bytes(), Stderr: diag.Bytes(), HadStderr: diag.Len() > 0}
		if e != nil && cmd.ProcessState != nil {
			r.ExitCode = cmd.ProcessState.ExitCode()
		}
		return r, e
	})
	source := PIDFDSource{Runner: runner, Services: services}
	_, exeErr := os.Readlink("/proc/" + text + "/exe")
	process, e := source.Open(ctx, pid)
	if e != nil {
		t.Fatal(e)
	}
	defer process.Close()
	dump := ProtectedDump{}
	before, e := dump.Stamp(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e := process.RequestJSON(ctx); e != nil {
		t.Fatal(e)
	}
	fresh := false
	for !fresh {
		raw, stamp, e := dump.Read(ctx)
		if e == nil && stamp != before {
			_, e = DecodeSnapshot(raw)
			fresh = e == nil
		}
		if fresh {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no fresh dump with restricted capset")
		case <-time.After(15 * time.Millisecond):
		}
	}
	if e := process.Alive(ctx); e != nil {
		t.Fatal(e)
	}
	services.state.CGroup = "/foreign-unit"
	if _, e := source.Open(ctx, pid); e == nil {
		t.Fatal("unit cgroup mismatch accepted")
	}
	raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "capabilities": caps, "proc_exe_denied": exeErr != nil, "pidfd_signal_and_fresh_dump": fresh, "same_uid_as_daemon": os.Geteuid() == 0}, "", "  ")
	if e := os.WriteFile(filepath.Join(os.Getenv("NGFW_M5_KEEPALIVED_NATIVE"), "capability-child.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
