package netserviceexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func TestRunnerChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	switch os.Args[len(os.Args)-1] {
	case "large":
		fmt.Print(strings.Repeat("x", 4096))
	case "sleep":
		time.Sleep(5 * time.Second)
	case "secret":
		fmt.Fprint(os.Stderr, "private-authentication-value")
		os.Exit(9)
	case "argv":
		fmt.Print("literal;$(command)")
	}
	os.Exit(0)
}
func helperRunner(t *testing.T) *ExecRunner {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	r := NewRunner()
	r.paths = map[ToolID]string{VTYSH: exe}
	r.verify = func(string) error { return nil }
	r.stdoutLimit = 128
	r.timeout = 2 * time.Second
	return r
}
func TestExecutionBoundary(t *testing.T) {
	for _, tt := range []struct{ mode, code string }{{"large", "M5_OUTPUT_LIMIT"}, {"sleep", "M5_TIMEOUT"}, {"secret", "M5_APPLY_FAILED"}} {
		t.Run(tt.mode, func(t *testing.T) {
			r := helperRunner(t)
			start := time.Now()
			result, e := r.Run(context.Background(), Command{Tool: VTYSH, Phase: Prepare, Args: []string{"-test.run=^TestRunnerChild$", "--", tt.mode}, SecretOutput: true})
			var ae *ns.AdapterError
			if !errors.As(e, &ae) || ae.Code != tt.code {
				t.Fatalf("result=%#v error=%v", result, e)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("execution was not bounded")
			}
			if bytes.Contains(result.Stderr, []byte("private")) || strings.Contains(e.Error(), "authentication") {
				t.Fatal("secret leaked")
			}
			if len(result.Stdout) > 128 {
				t.Fatal("output cap failed")
			}
		})
	}
	r := helperRunner(t)
	result, e := r.Run(context.Background(), Command{Tool: VTYSH, Phase: Prepare, Args: []string{"-test.run=^TestRunnerChild$", "--", "argv"}})
	if e != nil || string(result.Stdout) != "literal;$(command)" {
		t.Fatalf("argv executed as shell: %q %v", result.Stdout, e)
	}
	for _, c := range []Command{{Tool: "sh", Phase: Apply}, {Tool: VTYSH, Phase: "untrusted"}, {Tool: VTYSH, Phase: Apply, Args: []string{"bad\ncommand"}}} {
		if _, e := r.Run(context.Background(), c); e == nil {
			t.Fatal("untrusted execution accepted")
		}
	}
}
