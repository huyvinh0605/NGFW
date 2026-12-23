package keepalived

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

type ProfileVerifier interface{ Verify(context.Context) error }
type ConfigTest func(context.Context, string) error

// PreparedConfig is a preflight result, not authority to change a daemon.
// Lifecycle activation still requires the coordinator WAL and closed admission.
type PreparedConfig struct {
	Generation     ns.Generation
	IntentDigest   string
	Enabled        bool
	Config, Intent ns.ArtifactRef
}

// PrepareConfig writes immutable private artifacts and checks them with native
// Keepalived. It never publishes active config, starts a process or changes VIPs.
func PrepareConfig(ctx context.Context, c domain.Config, b RenderBindings, artifacts *state.ArtifactStore, runner ex.Runner, installed ProfileVerifier) (PreparedConfig, error) {
	if runner == nil {
		return PreparedConfig{}, errors.New("M5_FIELD_INVALID: Keepalived preflight dependencies")
	}
	return prepareConfig(ctx, c, b, artifacts, directConfigTest(runner), installed)
}

func prepareConfig(ctx context.Context, c domain.Config, b RenderBindings, artifacts *state.ArtifactStore, check ConfigTest, installed ProfileVerifier) (PreparedConfig, error) {
	if artifacts == nil || check == nil || installed == nil {
		return PreparedConfig{}, errors.New("M5_FIELD_INVALID: Keepalived preflight dependencies")
	}
	if e := ctx.Err(); e != nil {
		return PreparedConfig{}, e
	}
	// Detach the complete intent once, before installed/runner callbacks. Every
	// artifact and digest must describe that same snapshot even if a callback
	// changes caller-owned nested slices synchronously.
	intent, e := json.Marshal(c)
	if e != nil {
		return PreparedConfig{}, e
	}
	var frozen domain.Config
	if e := json.Unmarshal(intent, &frozen); e != nil {
		return PreparedConfig{}, e
	}
	raw, e := Render(frozen, b)
	if e != nil {
		return PreparedConfig{}, e
	}
	enabled := domain.UsesNetworkServices(frozen) && frozen.NetworkServices.HA != nil && frozen.NetworkServices.HA.Enabled
	if enabled {
		// Reject a removed account/helper before the native parser can discard
		// the script and leave an instance without readiness tracking.
		if e := installed.Verify(ctx); e != nil {
			return PreparedConfig{}, e
		}
	}
	if e := ctx.Err(); e != nil {
		return PreparedConfig{}, e
	}
	confRef, e := artifacts.Put("keepalived", raw)
	if e != nil {
		return PreparedConfig{}, e
	}
	intentRef, e := artifacts.Put("ha_intent", intent)
	if e != nil {
		return PreparedConfig{}, e
	}
	if e := ctx.Err(); e != nil {
		return PreparedConfig{}, e
	}
	if enabled {
		path, e := artifacts.Path(confRef)
		if e != nil {
			return PreparedConfig{}, e
		}
		if e := checkConfig(ctx, check, path); e != nil {
			return PreparedConfig{}, e
		}
	}
	if e := ctx.Err(); e != nil {
		return PreparedConfig{}, e
	}
	return PreparedConfig{Generation: b.Generation, IntentDigest: state.Digest(intent), Enabled: enabled, Config: confRef, Intent: intentRef}, nil
}

func checkConfig(ctx context.Context, check ConfigTest, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := check(ctx, path)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func directConfigTest(runner ex.Runner) ConfigTest {
	return func(ctx context.Context, path string) error {
		r, err := runner.Run(ctx, ex.Command{Tool: ex.Keepalived, Phase: ex.Prepare, Args: []string{"--config-test", "-P", "-f", path}})
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if err != nil || r.ExitCode != 0 || r.Truncated || r.HadStderr || len(bytes.TrimSpace(r.Stderr)) != 0 || len(bytes.TrimSpace(r.Stdout)) != 0 {
			return syntaxRejected()
		}
		return nil
	}
}

func syntaxRejected() error {
	return errors.New("M5_SYNTAX_REJECTED: Keepalived native preflight")
}
