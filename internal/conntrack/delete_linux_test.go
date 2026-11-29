//go:build linux

package conntrack

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/mdlayher/netlink"
	"github.com/ti-mo/netfilter"
)

func TestDeleteRequestRequiresTupleIDAndCorrectZone(t *testing.T) {
	tuple := domain.Tuple{Family: domain.FamilyIPv4, Protocol: 6, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 42000, DstIP: netip.MustParseAddr("10.20.0.10"), DstPort: 18200}
	id := Identity{Family: domain.FamilyIPv4, ID: 123, Zone: 9, Original: tuple}
	request, err := deleteConntrackRequest(id)
	if err != nil {
		t.Fatal(err)
	}
	header, attrs, err := netfilter.UnmarshalNetlink(request)
	if err != nil || header.MessageType != 2 || request.Header.Flags&netlink.Acknowledge == 0 {
		t.Fatalf("invalid DELETE request: %+v %v", header, err)
	}
	foundTuple, foundID, foundZone := false, false, false
	for _, attr := range attrs {
		switch attr.Type {
		case 1:
			foundTuple = attr.Nested && len(attr.Children) == 2
		case 12:
			foundID = binary.BigEndian.Uint32(attr.Data) == 123
		case 18:
			foundZone = binary.BigEndian.Uint16(attr.Data) == 9
		}
	}
	if !foundTuple || !foundID || !foundZone {
		t.Fatalf("unsafe deletion filters: %+v", attrs)
	}
	for _, unsafe := range []Identity{{}, {Family: id.Family, ID: 123}, {Family: id.Family, Original: tuple}, {Family: domain.FamilyIPv6, ID: 123, Original: tuple}} {
		if _, err := deleteConntrackRequest(unsafe); !errors.Is(err, ErrAmbiguousIdentity) {
			t.Fatalf("unsafe DELETE permitted: %+v %v", unsafe, err)
		}
	}
}

func TestLinuxDeleteExactStateInIsolatedNamespace(t *testing.T) {
	if os.Getenv("NGFW_CONNTRACK_DELETE_TEST") != "1" {
		t.Skip("requires explicitly isolated network namespace")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := os.Readlink("/proc/1/ns/net")
	if err != nil || current == initial {
		t.Fatal("refusing conntrack deletion test in host network namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, "ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %s %v", output, err)
	}
	// A fresh namespace has no conntrack hook users until a rule references
	// conntrack. Register it before opening the test sockets.
	command := exec.CommandContext(ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader("table inet ngfw_term_test {\n chain output {\n type filter hook output priority filter; policy accept;\n ct state new,established counter\n }\n}\n")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("enable namespace conntrack: %s %v", output, err)
	}
	source, err := NewLinuxSource("termination-test")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	dial := func() (net.Conn, net.Conn, Record) {
		t.Helper()
		client, err := net.DialTimeout("tcp4", server.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		tuple := domain.Tuple{Family: domain.FamilyIPv4, Protocol: 6, SrcIP: netip.MustParseAddr("127.0.0.1"), DstIP: netip.MustParseAddr("127.0.0.1"), SrcPort: uint16(client.LocalAddr().(*net.TCPAddr).Port), DstPort: uint16(server.Addr().(*net.TCPAddr).Port)}
		record, err := source.LookupReply(ctx, tuple.Reverse(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return client, peer, record
	}
	client, peer, record := dial()
	defer client.Close()
	defer peer.Close()
	otherClient, otherPeer, other := dial()
	defer otherClient.Close()
	defer otherPeer.Close()
	id := Identity(record.Identity)
	wrong := id
	wrong.ID++
	if err := source.Delete(ctx, wrong); !errors.Is(err, ErrAmbiguousIdentity) {
		t.Fatalf("wrong incarnation accepted: %v", err)
	}
	if _, err := source.Get(ctx, id); err != nil {
		t.Fatalf("wrong-ID request deleted actual state: %v", err)
	}
	if err := source.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Get(ctx, id); !errors.Is(err, ErrFlowNotFound) {
		t.Fatalf("deleted state still present: %v", err)
	}
	if _, err := source.Get(ctx, Identity(other.Identity)); err != nil {
		t.Fatalf("unrelated state removed: %v", err)
	}
	if err := source.Delete(ctx, id); err != nil {
		t.Fatalf("already absent state is not idempotent: %v", err)
	}
}
