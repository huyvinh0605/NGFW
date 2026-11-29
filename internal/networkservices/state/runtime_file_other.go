//go:build !linux

package state

import (
	"errors"
	"os"
)

func runtimeFileSafe(os.FileInfo, int) bool { return false }
func prepareRuntimeFile(*os.File, int) error {
	return errors.New("M5_CAPABILITY_UNSUPPORTED: native Linux runtime publication required")
}
