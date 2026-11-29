package wan

import (
	"context"
	"github.com/kltngfw/ngfw/internal/domain"
)

// Observation cannot install routes or change conntrack marks.
type WANBackend interface {
	Observe(context.Context, domain.WANMultiLinkConfig) (domain.WANStatus, error)
}
