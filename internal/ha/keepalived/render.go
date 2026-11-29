// Package keepalived renders the restricted M5 VRRP profile. The daemon, not
// this package, performs election and changes VIPs.
package keepalived

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/ha/readiness"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const RuntimeDirectory = "/run/ngfw-m5/keepalived"
const EventsPath = RuntimeDirectory + "/events.fifo"

type RenderBindings struct{ Generation ns.Generation }

// Names must survive changes in array order: Keepalived matches old instances
// by name during reload. The shared validator restricts IDs to safe tokens.
func instanceName(id string) string { return "ngfw_vrrp_" + id }

// Keepalived restores script success by name during reload. Generation in the
// name prevents an old successful result overriding init_fail for new intent.
func scriptName(id string, g ns.Generation) string { return fmt.Sprintf("ngfw_ready_%d_%s", g, id) }
func syncName(id string) string                    { return "ngfw_sync_" + id }

// Render is pure: the helper, account, syntax and identifiers are selected by
// the appliance, never supplied as commands or script paths by the candidate.
func Render(c domain.Config, b RenderBindings) ([]byte, error) {
	if b.Generation == 0 || len((config.Validator{}).Validate(c)) != 0 {
		return nil, errors.New("M5_FIELD_INVALID: VRRP intent")
	}
	if !domain.UsesNetworkServices(c) || c.NetworkServices.HA == nil || !c.NetworkServices.HA.Enabled {
		// Previously active HA can be disabled without retaining scripts or VIPs.
		// The lifecycle adapter stops the dedicated unit; the pure empty intent
		// does not require an installed account or helper.
		return []byte("! Generated M5 VRRP disabled; no managed resources.\n"), nil
	}
	h := domain.CloneNetworkServices(c.NetworkServices).HA
	slices.SortFunc(h.Groups, func(a, b domain.VRRPGroup) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(h.SyncGroups, func(a, b domain.VRRPSyncGroup) int { return strings.Compare(a.ID, b.ID) })
	names := make(map[string]string, len(c.Interfaces))
	for _, i := range c.Interfaces {
		names[i.ID] = i.SystemName
	}
	var out bytes.Buffer
	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	line("! Generated M5 VRRP; Keepalived owns VIPs.")
	line("global_defs {")
	line("  script_user ngfw-ha ngfw-ha")
	line("  enable_script_security")
	line("  json_version 2")
	line("  vrrp_notify_fifo %s", EventsPath)
	line("  fifo_write_vrrp_states_on_reload")
	line("}")
	for _, g := range h.Groups {
		deps := domain.VRRPDependencies(g)
		line("vrrp_script %s {", scriptName(g.ID, b.Generation))
		line("  script \"%s -generation %d -dependencies %s\"", readiness.HelperPath, b.Generation, strings.Join(deps, ","))
		line("  interval 1")
		line("  timeout 1")
		line("  fall 1")
		line("  rise 1")
		line("  weight 0")
		line("  init_fail")
		line("}")
	}
	for _, g := range h.SyncGroups {
		sort.Strings(g.Members)
		line("vrrp_sync_group %s {", syncName(g.ID))
		line("  group {")
		for _, id := range g.Members {
			line("    %s", instanceName(id))
		}
		line("  }")
		line("}")
	}
	for _, g := range h.Groups {
		sort.Strings(g.Addresses)
		sort.Strings(g.Peers)
		sort.Strings(g.TrackInterfaces)
		priority, advert := g.Priority, g.AdvertSeconds
		if priority == 0 {
			priority = 100
		}
		if advert == 0 {
			advert = 1
		}
		line("vrrp_instance %s {", instanceName(g.ID))
		line("  state BACKUP")
		line("  interface %s", names[g.InterfaceID])
		line("  version 3")
		// Accept mode avoids Keepalived installing its own no_accept firewall
		// rules. Engine INPUT/OUTPUT admission remains authoritative.
		line("  accept")
		line("  virtual_router_id %d", g.VRID)
		line("  priority %d", priority)
		line("  advert_int %d", advert)
		if !g.Preempt {
			line("  nopreempt")
		} else if g.PreemptDelaySeconds != 0 {
			line("  preempt_delay %d", g.PreemptDelaySeconds)
		}
		line("  unicast_src_ip %s", g.LocalAddress)
		line("  track_src_ip")
		line("  check_unicast_src")
		line("  unicast_fault_no_peer")
		line("  unicast_ttl 255")
		line("  unicast_peer {")
		for _, peer := range g.Peers {
			line("    %s min_ttl 255 max_ttl 255", peer)
		}
		line("  }")
		line("  virtual_ipaddress {")
		for _, addr := range g.Addresses {
			line("    %s dev %s", addr, names[g.InterfaceID])
		}
		line("  }")
		if len(g.TrackInterfaces) > 0 {
			line("  track_interface {")
			for _, id := range g.TrackInterfaces {
				line("    %s weight 0", names[id])
			}
			line("  }")
		}
		line("  track_script {")
		line("    %s", scriptName(g.ID, b.Generation))
		line("  }")
		line("}")
	}
	return out.Bytes(), nil
}
