package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/dataplane"
)

func inspectAdmissionConnections(ctx context.Context, output io.Writer) int {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		fmt.Fprintln(output, "Connection census requires Linux procfs")
		return 1
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		fmt.Fprintln(output, "Connection census namespace unavailable")
		return 1
	}
	source, err := conntrack.NewLinuxSource(namespace)
	if err != nil {
		fmt.Fprintln(output, "Connection census source unavailable")
		return 1
	}
	defer source.Close()
	report, err := dataplane.CollectAdmissionConnectionPreflight(ctx, source, dataplane.ExecProtectionInventoryProbe{}, strings.TrimSpace(string(boot)), namespace)
	encodeErr := json.NewEncoder(output).Encode(report)
	if err != nil || encodeErr != nil {
		return 1
	}
	return 0
}
