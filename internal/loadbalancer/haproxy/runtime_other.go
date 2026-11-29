//go:build !linux

package haproxy

import (
	"errors"
	"net"
)

func verifySocket(string, uint32) error {
	return errors.New("M5_CAPABILITY_UNSUPPORTED: Linux runtime socket required")
}
func verifyPeer(net.Conn, uint32) error {
	return errors.New("M5_CAPABILITY_UNSUPPORTED: Linux runtime socket required")
}
