package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/dataplane"
)

func runCommand(args []string, output io.Writer) int {
	flags := flag.NewFlagSet("ngfw-engine", flag.ContinueOnError)
	flags.SetOutput(output)
	verify := flags.Bool("verify-network", false, "verify Running interfaces/addresses/routes without changing kernel or configuration")
	inspectProtection := flags.Bool("inspect-protection", false, "read Linux hooks, tables and interfaces for admission planning; never applies rules")
	inspectConnections := flags.Bool("inspect-admission-connections", false, "read a bounded non-atomic conntrack census; no enforcement or session changes")
	admissionManifest := flags.String("verify-admission-deployment", "", "verify a local Admission manifest and current platform without applying rules")
	stateDir := os.Getenv("NGFW_STATE_DIR")
	if stateDir == "" {
		stateDir = "/var/lib/ngfw"
	}
	flags.StringVar(&stateDir, "state-dir", stateDir, "directory containing persisted running.json")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	modes := 0
	for _, enabled := range []bool{*verify, *inspectProtection, *inspectConnections, *admissionManifest != ""} {
		if enabled {
			modes++
		}
	}
	if modes != 1 {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if *inspectConnections {
		return inspectAdmissionConnections(ctx, output)
	}
	if *admissionManifest != "" {
		if err := registerAdmissionDeployment(ctx, dataplane.NewNftRunner(os.Getenv("NGFW_NFT_BINARY")), *admissionManifest); err != nil {
			fmt.Fprintf(output, "FAIL Admission deployment: %v\n", err)
			return 1
		}
		fmt.Fprintln(output, "PASS Admission deployment metadata and platform; no kernel mutation performed")
		return 0
	}
	if *inspectProtection {
		inventory, err := dataplane.CollectProtectionInventory(ctx, dataplane.ExecProtectionInventoryProbe{NftBinary: os.Getenv("NGFW_NFT_BINARY"), IPBinary: os.Getenv("NGFW_IP_BINARY")}, time.Now())
		if err == nil {
			err = dataplane.WriteProtectionInventory(output, inventory)
		}
		if err != nil {
			fmt.Fprintf(output, "Protection inventory unavailable: %v\n", err)
			return 1
		}
		return 0
	}
	return verifyNetworkCommand(ctx, stateDir, dataplane.NewExecIPCommandRunner(os.Getenv("NGFW_IP_BINARY")), output)
}

func verifyNetworkCommand(ctx context.Context, stateDir string, runner dataplane.IPCommandRunner, output io.Writer) int {
	value, version, err := config.LoadRunningFile(filepath.Join(stateDir, "running.json"))
	if err == nil {
		err = dataplane.NewNetworkReconciler(runner).Verify(ctx, value)
	}
	if err != nil {
		fmt.Fprintf(output, "FAIL  Running network verification: %v\n", err)
		return 1
	}
	fmt.Fprintf(output, "PASS  Running network matches kernel (version=%d, interfaces=%d, configured_routes=%d)\n", version.Version, len(value.Interfaces), len(value.Routes))
	return 0
}

func monitorNetwork(ctx context.Context, controller *dataplane.Controller, logger *slog.Logger, wrapped ...func(context.Context) (bool, error)) {
	maintain := controller.MaintainNetwork
	if len(wrapped) != 0 {
		maintain = wrapped[0]
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastError := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			repaired, err := maintain(checkCtx)
			cancel()
			if err != nil {
				if err.Error() != lastError {
					logger.Error("managed network verification/repair failed", "error", err)
				}
				lastError = err.Error()
				continue
			}
			if repaired {
				logger.Warn("managed network drift reconciled to applied configuration")
			}
			lastError = ""
		}
	}
}
