//go:build !linux

package keepalived

import (
	"context"
	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
)

type ProtectedDump struct{}

func (ProtectedDump) Stamp(context.Context) (DumpStamp, error) {
	return DumpStamp{}, haError("STATUS", "M5_CAPABILITY_UNSUPPORTED")
}
func (ProtectedDump) Read(context.Context) ([]byte, DumpStamp, error) {
	return nil, DumpStamp{}, haError("STATUS", "M5_CAPABILITY_UNSUPPORTED")
}

type PIDFDSource struct {
	Runner   ex.Runner
	Services ex.ServiceManager
}

func (PIDFDSource) Open(context.Context, int) (DumpProcess, error) {
	return nil, haError("STATUS", "M5_CAPABILITY_UNSUPPORTED")
}
