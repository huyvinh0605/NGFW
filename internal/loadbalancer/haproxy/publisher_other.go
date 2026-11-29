//go:build !linux

package haproxy

import "errors"

func readPublished(string, int) ([]byte, error) {
	return nil, errors.New("M5_CAPABILITY_UNSUPPORTED: Linux publication required")
}
