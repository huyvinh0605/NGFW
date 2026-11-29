// ngfw-ha-health is a fixed, read-only Keepalived track_script helper. It never
// runs a shell, calls the API, probes daemons, writes files or changes VIPs.
package main

import (
	"flag"
	"io"
	"os"
	"strings"

	"github.com/kltngfw/ngfw/internal/ha/readiness"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func health(args []string) int {
	f := flag.NewFlagSet("ngfw-ha-health", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	g := f.Uint64("generation", 0, "accepted generation")
	required := f.String("dependencies", "ENGINE,M1", "fixed dependency names")
	if f.Parse(args) != nil || f.NArg() != 0 || *g == 0 || len(*required) > 64 {
		return 1
	}
	r, e := readiness.ReadRecord(readiness.Path)
	if e != nil {
		return 1
	}
	boot, e := readiness.BootID()
	if e != nil {
		return 1
	}
	if readiness.EvaluateReadiness(r, boot, (ns.SystemClock{}).BoottimeNS(), ns.Generation(*g), strings.Split(*required, ",")) != nil {
		return 1
	}
	return 0
}
func main() { os.Exit(health(os.Args[1:])) }
