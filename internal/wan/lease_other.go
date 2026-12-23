//go:build !linux

package wan

import (
	"context"
	"os"
)

type ProcSysctl struct{}

func (ProcSysctl) Read(context.Context, string) (string, error) {
	return "", wanError("SYSCTL", "M5_CAPABILITY_UNSUPPORTED")
}
func (ProcSysctl) Write(context.Context, string, string) error {
	return wanError("SYSCTL", "M5_CAPABILITY_UNSUPPORTED")
}
func removeLeaseJournal(path string) error { return os.Remove(path) }
