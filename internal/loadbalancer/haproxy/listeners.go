package haproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

type listener struct {
	bind netip.AddrPort
	uid  uint32
}

func decodeListeners(raw []byte, family int) ([]listener, error) {
	s := bufio.NewScanner(bytes.NewReader(raw))
	if !s.Scan() || !strings.Contains(s.Text(), "local_address") || !strings.Contains(s.Text(), "uid") {
		return nil, backendError("LISTENERS", ns.ErrUnavailable, nil)
	}
	var sockets []listener
	for s.Scan() {
		row := strings.Fields(s.Text())
		if len(row) < 8 {
			return nil, backendError("LISTENERS", ns.ErrUnavailable, nil)
		}
		if row[3] != "0A" {
			continue
		}
		addrRaw, portRaw, ok := strings.Cut(row[1], ":")
		octets, aerr := hex.DecodeString(addrRaw)
		port, perr := strconv.ParseUint(portRaw, 16, 16)
		uid, uerr := strconv.ParseUint(row[7], 10, 32)
		if !ok || aerr != nil || len(octets) != family || perr != nil || port == 0 || uerr != nil {
			return nil, backendError("LISTENERS", ns.ErrUnavailable, nil)
		}
		for i := 0; i < len(octets); i += 4 {
			word := binary.BigEndian.Uint32(octets[i:])
			binary.NativeEndian.PutUint32(octets[i:], word)
		}
		addr, _ := netip.AddrFromSlice(octets)
		sockets = append(sockets, listener{bind: netip.AddrPortFrom(addr.Unmap(), uint16(port)), uid: uint32(uid)})
	}
	if err := s.Err(); err != nil {
		return nil, backendError("LISTENERS", ns.ErrUnavailable, err)
	}
	return sockets, nil
}

func listenerBindings(c domain.Config) map[netip.AddrPort]bool {
	out := map[netip.AddrPort]bool{}
	if enabled(c) {
		for _, service := range c.NetworkServices.LoadBalancer.Services {
			if addr, err := netip.ParseAddr(service.ListenAddress); err == nil {
				out[netip.AddrPortFrom(addr, service.Port)] = true
			}
		}
	}
	return out
}

// CheckListeners is read-only. It allows an existing listener only if the
// exact binding is in the verified old intent and has the installed worker UID.
func CheckListeners(ctx context.Context, old, target domain.Config, uid uint32) error {
	bindings := listenerBindings(target)
	if len(bindings) == 0 {
		return ctx.Err()
	}
	if uid == 0 {
		return backendError("LISTENERS", ns.ErrUnsupported, nil)
	}
	sockets, err := installedListeners(ctx)
	if err != nil {
		return err
	}
	return checkListeners(sockets, listenerBindings(old), bindings, uid)
}

func checkListeners(sockets []listener, old, target map[netip.AddrPort]bool, uid uint32) error {
	for bind := range target {
		for _, socket := range sockets {
			if socket.bind.Port() != bind.Port() || (!socket.bind.Addr().IsUnspecified() && socket.bind.Addr() != bind.Addr()) {
				continue
			}
			if socket.uid != uid || socket.bind != bind || !old[bind] {
				return backendError("LISTENERS", ns.ErrConflict, nil)
			}
		}
	}
	return nil
}
