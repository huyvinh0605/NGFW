package keepalived

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const preflightDirectory = "/run/ngfw-m5/keepalived-preflight"

// SystemdConfigTest runs Keepalived's parser with the identity switching
// privileges required by script_security. Only the fixed verifier unit gets
// those privileges. The engine keeps its NET_ADMIN capability bound.
func SystemdConfigTest(runner ex.Runner) ConfigTest {
	return func(ctx context.Context, path string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := state.ReadPrivate(path, state.MaxArtifactBytes, true)
		if err != nil {
			return err
		}
		if err := state.CheckPrivateTree(preflightDirectory, true); err != nil {
			return errors.New("M5_CAPABILITY_UNSUPPORTED: Keepalived preflight directory")
		}
		// Each invocation owns its own pathname. A canceled systemctl job
		// may still finish, but can never read a later invocation's input.
		file, err := os.CreateTemp(preflightDirectory, "check-*.conf")
		if err != nil {
			return err
		}
		defer os.Remove(file.Name())
		_, writeErr := file.Write(data)
		closeErr := file.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		unit := "ngfw-keepalived-preflight@" + filepath.Base(file.Name()) + ".service"
		result, err := runner.Run(ctx, ex.Command{Tool: ex.Systemctl, Phase: ex.Prepare, Args: []string{"start", unit}})
		if err != nil || result.ExitCode != 0 || result.Truncated || result.HadStderr || len(result.Stdout) != 0 || len(result.Stderr) != 0 {
			return syntaxRejected()
		}
		return nil
	}
}
