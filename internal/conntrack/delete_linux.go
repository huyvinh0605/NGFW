//go:build linux

package conntrack

import (
	"context"
	"errors"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"
)

func (s *LinuxSource) Delete(ctx context.Context, id Identity) error {
	// Validate boot/namespace, timestamp and the current tuple before mutation.
	// CTA_ID in the DELETE also makes the kernel reject a successor which
	// reuses this tuple between GET and DELETE.
	if id.ID == 0 {
		return ErrAmbiguousIdentity
	}
	if _, err := s.Get(ctx, id); err != nil {
		if errors.Is(err, ErrFlowNotFound) {
			return nil
		}
		return err
	}
	request, err := deleteConntrackRequest(id)
	if err != nil {
		return err
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Strict: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sent, err := conn.Send(request)
	if err != nil {
		return err
	}
	buffer := make([]byte, maxConntrackDatagram)
	for {
		messages, _, err := readNetlinkDatagram(queryCtx, conn, buffer)
		if isReadTimeout(err) && queryCtx.Err() == nil {
			continue
		}
		if err != nil {
			return err
		}
		for _, msg := range messages {
			if msg.Header.Sequence != sent.Header.Sequence ||
				msg.Header.PID != 0 && msg.Header.PID != sent.Header.PID {
				return ErrAmbiguousIdentity
			}
			if msg.Header.Type != netlink.Error {
				return ErrDumpIncomplete
			}
			err := netlinkStatus(msg.Data)
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return err
		}
	}
}

func deleteConntrackRequest(id Identity) (netlink.Message, error) {
	// Never send CT_DELETE without an exact tuple: Linux interprets that as
	// a table flush. The ID protects a newer incarnation of the same tuple.
	if id.ID == 0 || !id.Original.Valid() || id.Original.Family != id.Family {
		return netlink.Message{}, ErrAmbiguousIdentity
	}
	tuple, family, err := tupleQueryAttribute(id.Original, 0)
	if err != nil {
		return netlink.Message{}, err
	}
	attrs := []netfilter.Attribute{tuple, {Type: 12, Data: netfilter.Uint32Bytes(id.ID)}} // CTA_ID
	if id.Zone != 0 {
		attrs = append(attrs, netfilter.Attribute{Type: 18, Data: netfilter.Uint16Bytes(id.Zone)})
	}
	return netfilter.MarshalNetlink(netfilter.Header{
		SubsystemID: netfilter.NFSubsysCTNetlink,
		MessageType: 2, // IPCTNL_MSG_CT_DELETE
		Family:      family,
		Flags:       netlink.Request | netlink.Acknowledge,
	}, attrs)
}
