package conntrack

import (
	"context"
	"encoding/binary"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"
)

func readConntrackLimit(name string) *uint64 {
	data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_" + name)
	if err != nil {
		return nil
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return nil
	}
	return &value
}

func (s *LinuxSource) KernelMetrics(ctx context.Context) KernelSample {
	sample := KernelSample{BootID: s.bootID, Namespace: s.networkNS, Count: readConntrackLimit("count"), Max: readConntrackLimit("max")}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Strict: true})
	if err != nil {
		return sample
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(500 * time.Millisecond)
	}
	if ctx.Err() != nil || conn.SetReadDeadline(deadline) != nil || conn.SetWriteDeadline(deadline) != nil {
		return sample
	}
	request, err := netfilter.MarshalNetlink(netfilter.Header{
		SubsystemID: netfilter.NFSubsysCTNetlink,
		MessageType: 4, // IPCTNL_MSG_CT_GET_STATS_CPU
		Family:      netfilter.ProtoUnspec, Flags: netlink.Request | netlink.Dump,
	}, nil)
	if err != nil {
		return sample
	}
	messages, err := conn.Execute(request)
	if err != nil {
		return sample
	}
	cpus := make(map[uint16]CPUCounters)
	for _, msg := range messages {
		h, attrs, err := netfilter.UnmarshalNetlink(msg)
		if err != nil || msg.Header.Flags&netlink.DumpInterrupted != 0 || h.SubsystemID != netfilter.NFSubsysCTNetlink || h.MessageType != 4 {
			return sample
		}
		if _, duplicate := cpus[h.ResourceID]; duplicate {
			return sample
		}
		var counters CPUCounters
		for _, attr := range attrs {
			if len(attr.Data) != 4 {
				continue
			}
			value := binary.BigEndian.Uint32(attr.Data)
			switch attr.Type {
			case 9:
				counters.InsertFailed = &value
			case 10:
				counters.Drop = &value
			case 11:
				counters.EarlyDrop = &value
			}
		}
		cpus[h.ResourceID] = counters
	}
	sample.CPUs = cpus
	return sample
}
