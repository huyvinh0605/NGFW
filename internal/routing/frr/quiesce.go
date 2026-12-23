package frr

import (
	"context"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/routing"
)

var _ routing.Quiescer = (*Backend)(nil)

func (b *Backend) Quiesce(ctx context.Context, proof ns.Snapshot) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, e := b.readSnapshot(proof)
	if e != nil {
		return e
	}
	if e = b.opts.Installed.Verify(ctx); e != nil {
		return backendError("QUIESCE", ns.ErrUnsupported, e)
	}
	b.uncertain = true
	if e = b.opts.Services.Ensure(ctx, ex.FRRService, ex.Stop); e != nil {
		return e
	}
	s, e := b.opts.Services.Inspect(ctx, ex.FRRService)
	if e != nil || !s.Loaded || s.Active || s.PID != 0 {
		return backendError("QUIESCE", "M5_VERIFY_FAILED", e)
	}
	if b.active == nil {
		b.active = a
		b.loaded = true
	}
	b.suspended = true
	return nil
}
