package frr

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
)

// reservationConfig changes only the generated exact-prefix zebra guard. It
// never installs routes or replays learned RIB entries. /0 remains exact.
func reservationConfig(raw []byte, claims []resources.RouteClaim) ([]byte, error) {
	if len(claims) > 256 {
		return nil, backendError("RESERVE", ns.ErrValidation, nil)
	}
	prefixes := map[string]bool{}
	for _, c := range claims {
		p, e := netip.ParsePrefix(c.Key.Prefix)
		if e != nil || !p.Addr().Is4() || p.Masked().String() != c.Key.Prefix || c.Owner != resources.SentinelManaged || c.Protocol != resources.StaticRouteProtocol || c.Key.Family != 4 || c.Key.Table != 254 || c.Key.Type != 1 {
			return nil, backendError("RESERVE", ns.ErrValidation, nil)
		}
		prefixes[c.Key.Prefix] = true
	}
	lines := strings.Split(string(raw), "\n")
	at := -1
	out := []string{}
	for _, line := range lines {
		if strings.HasPrefix(line, "ip prefix-list ngfw_reserved ") {
			if at < 0 {
				at = len(out)
			}
			fields := strings.Fields(line)
			if line == "ip prefix-list ngfw_reserved seq 10 deny 0.0.0.0/0 le 32" {
				continue
			}
			if len(fields) != 7 || fields[3] != "seq" || (fields[5] != "permit" && fields[5] != "deny") {
				return nil, backendError("RESERVE", ns.ErrRecovery, nil)
			}
			if fields[5] == "permit" {
				prefixes[fields[6]] = true
			}
			continue
		}
		out = append(out, line)
	}
	if at < 0 {
		return nil, backendError("RESERVE", ns.ErrRecovery, nil)
	}
	keys := []string{}
	for p := range prefixes {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	insert := []string{}
	for i, p := range keys {
		insert = append(insert, fmt.Sprintf("ip prefix-list ngfw_reserved seq %d permit %s", (i+1)*10, p))
	}
	if len(insert) == 0 {
		insert = []string{"ip prefix-list ngfw_reserved seq 10 deny 0.0.0.0/0 le 32"}
	}
	result := append(append(append([]string{}, out[:at]...), insert...), out[at:]...)
	return []byte(strings.Join(result, "\n")), nil
}
func (b *Backend) Reserve(ctx context.Context, claims []resources.RouteClaim) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.loaded || b.active == nil || (b.uncertain && !b.suspended) {
		return backendError("RESERVE", ns.ErrRecovery, nil)
	}
	if b.suspended || !b.active.snapshot.WasEnabled {
		return b.awaitWithdrawal(ctx, claims)
	}
	if !b.loaded || b.active == nil {
		return backendError("RESERVE", ns.ErrRecovery, nil)
	}
	if !b.active.snapshot.WasEnabled {
		// No own FRR daemon to reserve. Still refuse a foreign dynamic collision.
		return b.awaitWithdrawal(ctx, claims)
	}
	raw, e := b.opts.Artifacts.Read(b.active.snapshot.Artifacts[0])
	if e != nil {
		return e
	}
	reserved, e := reservationConfig(raw, claims)
	if e != nil {
		return e
	}
	ref, e := b.opts.Artifacts.Put("frr_reserve", reserved)
	if e != nil {
		return e
	}
	b.uncertain = true // outer WAL must already hold the previous exact artifact
	if e = b.opts.Publisher.Publish(reserved); e != nil {
		return e
	}
	if e = b.reload(ctx, ref, ex.Reserve); e != nil {
		return e
	}
	if e = b.verifyConfig(ctx, ref); e != nil {
		return e
	}
	if e = b.awaitWithdrawal(ctx, claims); e != nil {
		return e
	}
	b.reserved = &ref
	return nil
}
func (b *Backend) awaitWithdrawal(ctx context.Context, claims []resources.RouteClaim) error {
	if len(claims) > 256 {
		return backendError("RESERVE", ns.ErrValidation, nil)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		observed, e := b.opts.Observer.Observe(waitCtx)
		if e != nil {
			return backendError("RESERVE", ns.ErrUnavailable, e)
		}
		found := false
		for _, r := range observed.Routes {
			if r.Key.Family != 4 || r.Key.Table != 254 || (r.Protocol != 186 && r.Protocol != 188) {
				continue
			}
			for _, c := range claims {
				if r.Key.Prefix == c.Key.Prefix {
					found = true
				}
			}
		}
		if !found {
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return backendError("RESERVE", ns.ErrConflict, waitCtx.Err())
		case <-timer.C:
		}
	}
}
func (b *Backend) reloadCommand(ctx context.Context, mode, path string, phase ex.CommandPhase) (ex.Result, error) {
	return b.opts.Runner.Run(ctx, ex.Command{Tool: ex.FRRReload, Phase: phase, SecretOutput: true, Args: []string{mode, "--stdout", "--log-level", "error", "--bindir", "/usr/bin", "--confdir", configDir, "--rundir", reloadDir, "--vty_socket", socketDir, path}})
}
func (b *Backend) reload(ctx context.Context, ref ns.ArtifactRef, phase ex.CommandPhase) error {
	ref, e := b.liveArtifact(ctx, ref, phase)
	if e != nil {
		return e
	}
	raw, e := b.opts.Artifacts.Read(ref)
	if e != nil {
		return e
	}
	if e = b.opts.Publisher.Publish(raw); e != nil {
		return backendError(string(phase), "M5_APPLY_FAILED", e)
	}
	// Ubuntu 8.4.4 implicitly calls vtysh("write") when the input filename
	// differs from confdir/frr.conf, even without --overwrite. Reload only the
	// protected file just published from the authenticated immutable artifact.
	// Verification still compares native state against the immutable artifact.
	r, e := b.reloadCommand(ctx, "--reload", configDir+"/frr.conf", phase)
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr {
		return backendError(string(phase), "M5_APPLY_FAILED", e)
	}
	return nil
}
