package ha

import (
	"context"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

type HABackend interface {
	Prepare(context.Context, domain.Config, ns.Generation) (ns.Prepared, error)
	Snapshot(context.Context) (ns.Snapshot, error)
	Apply(context.Context, ns.Prepared) (ns.ApplyReceipt, error)
	Verify(context.Context, ns.Prepared) error
	Restore(context.Context, ns.Snapshot) error
	Status(context.Context) (domain.HAStatus, error)
}
