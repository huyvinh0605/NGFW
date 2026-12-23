package management

import (
	"context"
	"net/netip"
	"os/exec"
	"time"
)

// MonitorRoutes probes configured targets through their selected egress NIC.
func (a *API) MonitorRoutes(ctx context.Context) {
	for ctx.Err() == nil {
		config, _ := a.Config.RunningSnapshot()
		devices := map[string]string{}
		for _, i := range config.Interfaces {
			devices[i.ID] = i.SystemName
		}
		samples := map[string]string{}
		for _, r := range config.Routes {
			if !r.Enabled || !r.Monitor || r.Blackhole {
				continue
			}
			ip, e := netip.ParseAddr(r.MonitorIP)
			if e != nil || devices[r.InterfaceID] == "" {
				continue
			}
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := exec.CommandContext(probe, "ping", "-n", "-c", "1", "-W", "1", "-I", devices[r.InterfaceID], ip.String()).Run()
			cancel()
			state := "Unknown"
			if err == nil {
				state = "Reachable"
			} else if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
				state = "No reply"
			}
			samples[r.ID] = state
		}
		a.mu.Lock()
		a.routeProbes = samples
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}
