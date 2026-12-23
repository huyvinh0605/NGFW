//go:build !linux

package dataplane

import (
	"github.com/kltngfw/ngfw/internal/domain"
	"os"
)

func checkAdmissionFileOwner(os.FileInfo) error { return domain.ErrProtectionUnsupported }
