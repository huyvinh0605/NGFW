package frr

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

var nativeHostname = regexp.MustCompile(`^hostname [A-Za-z0-9._-]{1,253}$`)

// FRR's whole-config reloader also compares global host/forwarding settings.
// Those are outside M5's authority. Mirror their CURRENT native values into
// the reload input, so the vendor diff issues no change for these contexts.
// They never enter Candidate or the authoritative desired artifact. Unknown
// contexts are not exempted from comparison, nor is any route/policy line.
func preserveGlobals(desired, running []byte) ([]byte, error) {
	if len(running) == 0 || len(running) > 2<<20 {
		return nil, statusDecodeError()
	}
	globals := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(running), "\n") {
		if strings.TrimSpace(line) != line {
			continue
		}
		key := ""
		switch line {
		case "ip forwarding", "no ip forwarding":
			key = "ipv4"
		case "ipv6 forwarding", "no ipv6 forwarding":
			key = "ipv6"
		}
		if strings.HasPrefix(line, "hostname ") {
			if !nativeHostname.MatchString(line) {
				return nil, statusDecodeError()
			}
			// Integrated output can contain both daemon and vtysh hostnames.
			// Preserve each bounded native context, without changing either.
			key = line
			if seen[key] {
				continue
			}
			if len(globals) >= 10 {
				return nil, statusDecodeError()
			}
		}
		if key != "" {
			if seen[key] {
				return nil, statusDecodeError()
			}
			seen[key] = true
			globals = append(globals, line)
		}
	}
	// FRR omits disabled forwarding commands in this profile. An absent native
	// line stays absent in both sides of the diff; do not invent a new setting.
	out := bytes.Clone(desired)
	if len(globals) > 0 {
		out = append([]byte(strings.Join(globals, "\n")+"\n"), out...)
	}
	return out, nil
}
func (b *Backend) liveArtifact(ctx context.Context, ref ns.ArtifactRef, phase ex.CommandPhase) (ns.ArtifactRef, error) {
	desired, e := b.opts.Artifacts.Read(ref)
	if e != nil {
		return ns.ArtifactRef{}, e
	}
	r, e := b.opts.Runner.Run(ctx, ex.Command{Tool: ex.VTYSH, Phase: phase, SecretOutput: true, Args: []string{"--config_dir", configDir, "--vty_socket", socketDir, "-c", "show running-config no-header"}})
	if e != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr {
		return ns.ArtifactRef{}, backendError(string(phase), ns.ErrUnavailable, e)
	}
	raw, e := preserveGlobals(desired, r.Stdout)
	if e != nil {
		return ns.ArtifactRef{}, e
	}
	return b.opts.Artifacts.Put("frr_live", raw)
}
