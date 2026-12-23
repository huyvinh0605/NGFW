//go:build !linux || !cgo || !modsecurity

package native

import "github.com/kltngfw/ngfw/internal/webinspection/waf"

type Handle struct{}

func PrepareAudit() bool { return false }

func LibraryFingerprint() (string, error) { return "", ErrUnsupported }

func Load(Config) (*Handle, error) { return nil, ErrUnsupported }
func (*Handle) Inspect(waf.WorkerJob) (waf.NativeResult, error) {
	return waf.NativeResult{}, ErrUnsupported
}
func (*Handle) Close() error { return nil }
