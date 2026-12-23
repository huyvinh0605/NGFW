//go:build linux

package completion

import (
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// AuthenticatePeer verifies kernel credentials and process incarnation against
// supervisor-pinned metadata. The caller still validates adapter capabilities,
// rules/config/profile hashes and epoch before admitting a registration.
func AuthenticatePeer(conn *net.UnixConn, expected PeerIdentity) error {
	if conn == nil || expected.PID <= 0 || expected.StartTicks == 0 || expected.BootID == "" {
		return ErrPeerIdentity
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return ErrPeerIdentity
	}
	var credentials *unix.Ucred
	var credentialErr error
	if err = raw.Control(func(fd uintptr) {
		credentials, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credentialErr != nil || credentials == nil {
		return ErrPeerIdentity
	}
	if credentials.Pid != expected.PID || credentials.Uid != expected.UID || credentials.Gid != expected.GID {
		return ErrPeerIdentity
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != expected.BootID {
		return ErrPeerIdentity
	}
	stat, err := os.ReadFile("/proc/" + strconv.FormatInt(int64(credentials.Pid), 10) + "/stat")
	if err != nil {
		return ErrPeerIdentity
	}
	// comm is parenthesized and can contain spaces or ')'; remaining fields
	// start at state (field 3), so starttime (field 22) has index 19.
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return ErrPeerIdentity
	}
	fields := strings.Fields(string(stat)[end+1:])
	if len(fields) <= 19 {
		return ErrPeerIdentity
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start != expected.StartTicks {
		return ErrPeerIdentity
	}
	return nil
}
