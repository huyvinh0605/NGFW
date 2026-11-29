//go:build !linux

package readiness

import "errors"

func BootID() (string, error) { return "", errors.New("Linux readiness required") }
func ReadRecord(string) (ReadyRecord, error) {
	return ReadyRecord{}, errors.New("Linux readiness required")
}
