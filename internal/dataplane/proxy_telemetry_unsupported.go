//go:build !linux

package dataplane

import (
	"context"
	"fmt"
)

func InstallProxyTransportTelemetry(context.Context, string) error {
	return fmt.Errorf("web transport telemetry requires Linux")
}
