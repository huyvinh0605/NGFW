//go:build !linux

package haproxy

import (
	"context"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

func installedListeners(context.Context) ([]listener, error) {
	return nil, backendError("LISTENERS", ns.ErrUnsupported, nil)
}
