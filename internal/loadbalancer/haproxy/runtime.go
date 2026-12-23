package haproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"path"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

type RuntimeReader interface {
	Observe(context.Context, domain.Config) (Observation, error)
}

// UnixRuntime has no public command passthrough. Only these fixed, read-only
// vendor commands can reach the worker socket; no API value becomes a command.
type UnixRuntime struct {
	Directory  string
	ServiceUID uint32
}

func (r UnixRuntime) query(ctx context.Context, command string, limit int64) ([]byte, error) {
	dir := r.Directory
	if dir == "" {
		dir = RuntimeDirectory
	}
	if !safeFile(dir) || len(dir+"/admin.sock") > 100 {
		return nil, errors.New("M5_FIELD_INVALID: runtime directory")
	}
	socket := path.Join(dir, "admin.sock")
	if e := verifySocket(socket, r.ServiceUID); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, e := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	if e = verifyPeer(c, r.ServiceUID); e != nil {
		return nil, e
	}
	deadline, _ := ctx.Deadline()
	if e = c.SetDeadline(deadline); e != nil {
		return nil, e
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, e = io.WriteString(c, command+"\n"); e != nil {
		return nil, e
	}
	raw, e := io.ReadAll(io.LimitReader(c, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("M5_OUTPUT_LIMIT: runtime response")
	}
	return raw, nil
}
func (r UnixRuntime) Observe(ctx context.Context, c domain.Config) (Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out Observation
	if !enabled(c) || len((config.Validator{}).Validate(c)) != 0 {
		return out, observationError()
	}
	schema, e := r.query(ctx, "show schema json", 64<<10)
	if e != nil {
		return out, e
	}
	info, e := r.query(ctx, "show info json", 64<<10)
	if e != nil {
		return out, e
	}
	// A 64x32 pool can exceed 40MB in native JSON. Keep each response <=2MB
	// and discard verbose vendor fields after each shard. Frontend/backend
	// summaries cover all proxies, so foreign configured objects remain visible.
	commands := []string{"show stat -1 1 -1 json", "show stat -1 2 -1 json"}
	for _, b := range c.NetworkServices.LoadBalancer.Backends {
		commands = append(commands, "show stat be_"+b.ID+" 4 -1 json")
	}
	for _, command := range commands {
		stats, e := r.query(ctx, command, 2<<20)
		if e != nil {
			return Observation{}, e
		}
		shard, e := DecodeRuntime(schema, info, stats)
		if e != nil {
			return Observation{}, e
		}
		out.Info = shard.Info
		out.Rows = append(out.Rows, shard.Rows...)
		if len(out.Rows) > 2208 {
			return Observation{}, observationError()
		}
	}
	last, e := r.query(ctx, "show info json", 64<<10)
	if e != nil {
		return out, e
	}
	again, e := DecodeInfo(last)
	if e != nil || again != out.Info {
		return Observation{}, observationError()
	}
	return out, nil
}
