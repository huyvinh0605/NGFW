package engine

import (
	"context"
	"github.com/kltngfw/ngfw/internal/domain"
)

// Configuration support is not web detector readiness. The epoch belongs to
// the existing engine event stream and changes when that engine restarts.
func (s *RuntimeServiceAdapter) WebMutationCapabilities(ctx context.Context) (domain.WebMutationCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return domain.WebMutationCapabilities{}, err
	}
	if s == nil || s.Runtime == nil || s.Runtime.Events == nil || s.Config == nil {
		return domain.WebMutationCapabilities{}, domain.ErrWebUnsupported
	}
	return domain.WebMutationCapabilities{SchemaVersion: 1, RuntimeEpoch: "web-config-" + s.Runtime.Events.StreamID(), ConfigWrite: true, HasExtension: domain.HasWebExtension(s.Config.Running())}, nil
}
