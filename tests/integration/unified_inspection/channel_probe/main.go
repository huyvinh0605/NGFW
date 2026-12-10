// channel_probe exercises the real Go transport against an isolated NFQUEUE
// sink. It deliberately has no completion producer: all results are unavailable.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/requestchannel"
)

func main() {
	endpoint := flag.String("endpoint", "127.0.0.1:48080", "isolated loopback sink")
	caseName := flag.String("case", "clean", "clean, alert, drop, pass")
	flag.Parse()
	tail := map[string]string{"clean": "CLEAN_END", "alert": "POC_ALERT_ONLY", "drop": "POC_LAST_ATTACK", "pass": "POC_LAST_ATTACK"}[*caseName]
	if tail == "" {
		fmt.Fprintln(os.Stderr, "invalid case")
		os.Exit(2)
	}
	c, _ := requestchannel.NewCoordinator(4)
	i, e := requestchannel.New(requestchannel.Config{Endpoint: netip.MustParseAddrPort(*endpoint), Epoch: "poc-sensor",
		RulesetID: "poc-only", RulesetHash: strings.Repeat("a", 64), Generation: 1, MaxInFlight: 4, MaxBytes: 1 << 20, Timeout: 1500 * time.Millisecond}, c)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	result, e := i.InspectRequest(context.Background(), strings.Repeat("5", 32), inspection.GateHTTPRequest{
		Method: "POST", Host: "fixture.test", Path: "/poc/" + *caseName, HTTPVersion: "HTTP/2.0", Body: []byte(strings.Repeat("A", 4096) + tail)})
	errText := ""
	if e != nil {
		errText = e.Error()
	}
	active, held := i.Usage()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"inspection": result, "error": errText, "active": active, "held_bytes": held,
		"fixture_identity_only": true, "completion_source": "NONE", "production_ready": false})
}
