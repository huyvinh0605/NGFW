// Package native is linked only into ngfw-web-worker with the modsecurity tag.
// Engine, API and the ICAP coordinator must remain independent of CGO.
package native

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

var (
	ErrUnsupported = errors.New("WEB_NATIVE_UNSUPPORTED")
	ErrLoad        = errors.New("WEB_NATIVE_LOAD_FAILED")
	ErrInspect     = errors.New("WEB_NATIVE_INSPECTION_FAILED")
)

// Config is supervisor-owned, never decoded from a request/ICAP frame. The
// artifact loader must verify and seal the entire include tree before Load.
// RulesFile is an absolute entrypoint in that immutable, read-only bundle.
type Config struct {
	RulesFile                                 string
	RulesDigest, ProfileDigest, LibraryDigest string
	Limits                                    waf.WorkerLimits
}

func (c Config) validate() error {
	if !filepath.IsAbs(c.RulesFile) || strings.ContainsRune(c.RulesFile, 0) || len(c.RulesFile) > 4096 || c.Limits.HeaderBytes < 1 || c.Limits.HeaderBytes > 64<<10 || c.Limits.URLBytes < 1 || c.Limits.URLBytes > 16<<10 || c.Limits.DecodedBytes < 1 || c.Limits.DecodedBytes > 4<<20 {
		return ErrLoad
	}
	for _, s := range []string{c.RulesDigest, c.ProfileDigest, c.LibraryDigest} {
		if len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
			return ErrLoad
		}
	}
	return nil
}
