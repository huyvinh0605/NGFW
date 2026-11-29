//go:build linux

package nftguard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	ex "github.com/kltngfw/ngfw/internal/netserviceexec"
	"golang.org/x/sys/unix"
)

type helperRequest struct {
	Action, Address, Source, Interface, DestinationMAC string
	UID                                                uint32
	Protocol, TTL                                      uint8
	Port                                               uint16
}
type nativeCommandLog struct {
	Command ex.Command `json:"command"`
	Result  ex.Result  `json:"result"`
	Error   string     `json:"error,omitempty"`
}
type nativeRunner struct {
	inner ex.Runner
	calls []nativeCommandLog
}

func (r *nativeRunner) Run(ctx context.Context, c ex.Command) (ex.Result, error) {
	v, e := r.inner.Run(ctx, c)
	log := nativeCommandLog{Command: c, Result: v}
	if e != nil {
		log.Error = e.Error()
	}
	r.calls = append(r.calls, log)
	return v, e
}

func isolatedNative(t *testing.T) {
	t.Helper()
	for _, kind := range []string{"net", "mnt"} {
		a, e1 := os.Readlink("/proc/self/ns/" + kind)
		b, e2 := os.Readlink("/proc/1/ns/" + kind)
		if e1 != nil || e2 != nil || a == b {
			t.Fatal("refusing host namespace", kind)
		}
	}
}
func checksum(b []byte) uint16 {
	s := uint32(0)
	for len(b) >= 2 {
		s += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		s += uint32(b[0]) << 8
	}
	for s>>16 != 0 {
		s = (s & 65535) + (s >> 16)
	}
	return ^uint16(s)
}
func sendFrame(v helperRequest) error {
	i, e := net.InterfaceByName(v.Interface)
	if e != nil {
		return e
	}
	dest, e := net.ParseMAC(v.DestinationMAC)
	if e != nil {
		return e
	}
	sourceIP, destIP := net.ParseIP(v.Source).To4(), net.ParseIP(v.Address).To4()
	if sourceIP == nil || destIP == nil {
		return fmt.Errorf("bad IP")
	}
	transport := make([]byte, 8)
	if v.Protocol == 6 {
		transport = make([]byte, 20)
		transport[12] = 0x50
		transport[13] = 2
		binary.BigEndian.PutUint16(transport[14:], 8192)
	}
	if v.Protocol == 6 || v.Protocol == 17 {
		binary.BigEndian.PutUint16(transport, 55000)
		binary.BigEndian.PutUint16(transport[2:], v.Port)
	}
	if v.Protocol == 17 {
		binary.BigEndian.PutUint16(transport[4:], uint16(len(transport)))
	}
	if v.Protocol == 6 {
		pseudo := append(append([]byte{}, sourceIP...), destIP...)
		pseudo = append(pseudo, 0, 6, 0, 20)
		pseudo = append(pseudo, transport...)
		binary.BigEndian.PutUint16(transport[16:], checksum(pseudo))
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(transport)))
	ip[8] = v.TTL
	ip[9] = v.Protocol
	copy(ip[12:], sourceIP)
	copy(ip[16:], destIP)
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	frame := append(append(append([]byte{}, dest...), i.HardwareAddr...), 8, 0)
	frame = append(frame, ip...)
	frame = append(frame, transport...)
	fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(binary.NativeEndian.Uint16([]byte{0x08, 0x00})))
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: i.Index, Halen: 6})
}
func TestNativeGuardHelper(t *testing.T) {
	value := os.Getenv("NGFW_M5_GUARD_HELPER")
	if value == "" {
		t.Skip("namespace helper only")
	}
	isolatedNative(t)
	var v helperRequest
	if e := json.Unmarshal([]byte(value), &v); e != nil {
		t.Fatal(e)
	}
	if v.UID != 0 {
		if e := syscall.Setgroups([]int{}); e != nil {
			t.Fatal(e)
		}
		if e := syscall.Setgid(int(v.UID)); e != nil {
			t.Fatal(e)
		}
		if e := syscall.Setuid(int(v.UID)); e != nil {
			t.Fatal(e)
		}
	}
	switch v.Action {
	case "server":
		l, e := net.Listen("tcp4", v.Address)
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		fmt.Fprintln(os.Stdout, "READY")
		for {
			conn, e := l.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4)
				if _, e := io.ReadFull(c, buf); e == nil {
					_, _ = c.Write([]byte("pong"))
				}
			}(conn)
		}
	case "client":
		d := net.Dialer{Timeout: 400 * time.Millisecond}
		if v.Source != "" {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(v.Source)}
		}
		c, e := d.Dial("tcp4", v.Address)
		ok := false
		if e == nil {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(400 * time.Millisecond))
			_, e = c.Write([]byte("ping"))
			buf := make([]byte, 4)
			if e == nil {
				_, e = io.ReadFull(c, buf)
			}
			ok = e == nil && string(buf) == "pong"
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": ok})
	case "raw":
		if e := sendFrame(v); e != nil {
			t.Fatal(e)
		}
	default:
		t.Fatal("unknown helper action")
	}
}

// Real nft, real sockets and packets, real bounded runner and WAL. Native
// routing adjacencies and production unit permissions are separate acceptance.
func TestNativeGuardWithinIsolatedNamespace(t *testing.T) {
	if os.Getenv("NGFW_M5_GUARD_NATIVE") != "1" {
		t.Skip("explicit isolated namespace lab only")
	}
	isolatedNative(t)
	if os.Geteuid() != 0 {
		t.Fatal("root namespace test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	runner := &nativeRunner{inner: ex.NewRunner()}
	checks := map[string]bool{}
	captures := map[string]json.RawMessage{}
	defer func() {
		if p := os.Getenv("NGFW_M5_GUARD_OUTPUT"); p != "" {
			raw, _ := json.MarshalIndent(map[string]any{"passed": !t.Failed(), "checks": checks, "captures": captures, "commands": runner.calls}, "", "  ")
			if e := os.WriteFile(p, raw, 0600); e != nil {
				t.Error(e)
			}
		}
	}()
	check := func(name string, ok bool) {
		t.Helper()
		checks[name] = ok
		if !ok {
			t.Fatal(name)
		}
	}
	run := func(tool ex.ToolID, args []string, input []byte) []byte {
		t.Helper()
		r, e := runner.Run(ctx, ex.Command{Tool: tool, Phase: ex.Apply, Args: args, Stdin: input})
		if e != nil || r.ExitCode != 0 || r.HadStderr {
			t.Fatalf("%s %v: %v %s", tool, args, e, r.Stderr)
		}
		return r.Stdout
	}
	ip := func(args ...string) { t.Helper(); run(ex.IP, args, nil) }
	peer := exec.CommandContext(ctx, "unshare", "--net", "sleep", "65")
	if e := peer.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = peer.Process.Kill(); _ = peer.Wait() }()
	peerID := strconv.Itoa(peer.Process.Pid)
	for n := 0; n < 50; n++ {
		a, _ := os.Readlink("/proc/" + peerID + "/ns/net")
		b, _ := os.Readlink("/proc/self/ns/net")
		if a != b && a != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	peerIP := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "nsenter", append([]string{"-t", peerID, "-n", "/usr/sbin/ip"}, args...)...)
		if out, e := c.CombinedOutput(); e != nil {
			t.Fatalf("peer ip %v: %v %s", args, e, out)
		}
	}
	ip("link", "set", "lo", "up")
	peerIP("link", "set", "lo", "up")
	for _, link := range []struct{ name, peer, local, remote string }{{"eth0", "p_wan", "192.0.2.2/24", "192.0.2.1/24"}, {"eth1", "p_lan", "10.10.0.1/24", "10.10.0.10/24"}, {"mgmt0", "p_mgmt", "192.168.100.1/24", "192.168.100.10/24"}} {
		ip("link", "add", link.name, "type", "veth", "peer", "name", link.peer)
		ip("link", "set", link.peer, "netns", peerID)
		ip("address", "add", link.local, "dev", link.name)
		ip("link", "set", link.name, "up")
		peerIP("address", "add", link.remote, "dev", link.peer)
		peerIP("link", "set", link.peer, "up")
	}
	peerIP("address", "add", "192.0.2.3/24", "dev", "p_wan")
	peerIP("address", "add", "10.10.0.11/24", "dev", "p_lan")
	// Private-netns sysctls only; make wrong-ingress tests reach INPUT rather
	// than accidentally passing because reverse-path filtering dropped first.
	for _, name := range []string{"all", "default", "eth0", "eth1", "mgmt0"} {
		if e := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	run(ex.NFT, []string{"-f", "-"}, []byte("table inet ngfw {\n comment \"native preservation sentinel\";\n chain input {\n type filter hook input priority 10; policy accept;\n }\n}\n"))
	sentinel := run(ex.NFT, []string{"-j", "list", "table", "inet", "ngfw"}, nil)
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	helper := func(v helperRequest, remote bool) *exec.Cmd {
		t.Helper()
		raw, _ := json.Marshal(v)
		args := []string{"-test.run=^TestNativeGuardHelper$"}
		if remote {
			args = append([]string{"-t", peerID, "-n", self}, args...)
		}
		binary := self
		if remote {
			binary = "nsenter"
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = append(os.Environ(), "NGFW_M5_GUARD_HELPER="+string(raw))
		return cmd
	}
	server := func(address string, remote bool, uid uint32) *exec.Cmd {
		t.Helper()
		c := helper(helperRequest{Action: "server", Address: address, UID: uid}, remote)
		out, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		var stderr bytes.Buffer
		c.Stderr = &stderr
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		ready := make(chan string, 1)
		go func() {
			s := bufio.NewScanner(out)
			if s.Scan() {
				ready <- s.Text()
			} else {
				ready <- ""
			}
		}()
		select {
		case s := <-ready:
			if s != "READY" {
				t.Fatal(address, s, stderr.String())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("helper server timeout", address)
		}
		return c
	}
	client := func(address, source string, remote bool, uid uint32) bool {
		t.Helper()
		out, e := helper(helperRequest{Action: "client", Address: address, Source: source, UID: uid}, remote).CombinedOutput()
		if e != nil {
			t.Fatal(e, string(out))
		}
		return bytes.Contains(out, []byte(`"ok":true`))
	}
	bgp := server("192.0.2.2:179", false, 0)
	_ = server("192.0.2.1:179", true, 0)
	proxy := server("192.0.2.2:18088", false, 60001)
	_ = server("0.0.0.0:19080", true, 0)
	_ = server("0.0.0.0:19081", true, 0)
	// Use the same real backend constructor/prepare/apply/restore paths as the
	// coordinator. Only the higher-level M1/daemon adapters are outside this test.
	r := newGuardRig(t)
	r.backend.options.Runner = runner
	before, closed, open := r.prepare(t)
	r.journal(t, r.old, r.target, 6, before, closed, open)
	check("prepare_no_table_mutation", !bytes.Contains(run(ex.NFT, []string{"-j", "list", "tables"}, nil), []byte(Table)))
	if e = r.backend.Apply(ctx, closed); e != nil {
		_, expected, _ := r.backend.load(closed)
		captures["expected_closed"] = expected
		got, _ := runner.Run(ctx, ex.Command{Tool: ex.NFT, Phase: ex.Verify, Args: []string{"-j", "-nn", "list", "table", "inet", Table}})
		if json.Valid(got.Stdout) {
			captures["actual_closed"] = got.Stdout
		}
		t.Fatal("closed apply", e, errors.Unwrap(e))
	}
	check("closed_apply", true)
	check("closed_verify", r.backend.Verify(ctx, closed) == nil)
	check("closed_bgp_denied", !client("192.0.2.2:179", "192.0.2.1", true, 0))
	check("closed_listener_denied", !client("192.0.2.2:18088", "192.0.2.1", true, 0))
	captures["closed"] = run(ex.NFT, []string{"-j", "-nn", "list", "table", "inet", Table}, nil)
	check("open_before_publication_rejected", r.backend.Apply(ctx, open) != nil)
	r.running, r.generation = r.target, 7
	if e = r.backend.Apply(ctx, open); e != nil {
		t.Fatal(e, errors.Unwrap(e))
	}
	check("open_verify", r.backend.Verify(ctx, open) == nil)
	check("bgp_configured_peer_allowed", client("192.0.2.2:179", "192.0.2.1", true, 0))
	check("bgp_wrong_peer_denied", !client("192.0.2.2:179", "192.0.2.3", true, 0))
	check("bgp_initiated_reply_allowed", client("192.0.2.1:179", "192.0.2.2", false, 0))
	check("listener_and_uid_established_reply_allowed", client("192.0.2.2:18088", "192.0.2.1", true, 0))
	check("uid_backend_allowed", client("10.10.0.10:19080", "", false, 60001))
	check("uid_check_port_allowed", client("10.10.0.10:19081", "", false, 60001))
	check("uid_unconfigured_backend_denied", !client("10.10.0.11:19080", "", false, 60001))
	check("other_uid_unaffected", client("10.10.0.11:19080", "", false, 0))
	counter := func(label string) int64 {
		t.Helper()
		raw := run(ex.NFT, []string{"-j", "list", "table", "inet", Table}, nil)
		d, e := decode(raw)
		if e != nil {
			t.Fatal(e)
		}
		var count int64
		for _, o := range d.NFT {
			if r, ok := o["rule"].(map[string]any); ok && r["comment"] == "m5:"+label {
				for _, v := range r["expr"].([]any) {
					if c, ok := v.(map[string]any)["counter"].(map[string]any); ok {
						n, _ := c["packets"].(json.Number).Int64()
						count += n
					}
				}
			}
		}
		return count
	}
	macs := map[string]string{}
	for _, name := range []string{"eth0", "mgmt0"} {
		i, e := net.InterfaceByName(name)
		if e != nil {
			t.Fatal(e)
		}
		macs[name] = i.HardwareAddr.String()
	}
	rawCheck := func(name string, v helperRequest, label string) {
		t.Helper()
		start := counter(label)
		out, e := helper(v, true).CombinedOutput()
		if e != nil {
			t.Fatal(e, string(out))
		}
		deadline := time.Now().Add(time.Second)
		for counter(label) <= start && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		check(name, counter(label) > start)
	}
	for _, v := range []struct {
		name       string
		proto, ttl uint8
		port       uint16
		label      string
	}{{"ospf_authorized", 89, 1, 0, "ospf:wan:allow"}, {"ospf_wrong_ttl", 89, 64, 0, "ospf:drop"}, {"bfd_authorized", 17, 255, 3784, "bfd:router:allow"}, {"bfd_wrong_ttl", 17, 64, 3784, "bfd:drop"}, {"vrrp_authorized", 112, 255, 0, "vrrp:gateway:allow"}, {"vrrp_wrong_ttl", 112, 64, 0, "vrrp:drop"}} {
		rawCheck(v.name, helperRequest{Action: "raw", Address: "192.0.2.2", Source: "192.0.2.1", Interface: "p_wan", DestinationMAC: macs["eth0"], Protocol: v.proto, TTL: v.ttl, Port: v.port}, v.label)
	}
	for _, v := range []struct {
		name       string
		proto, ttl uint8
		port       uint16
		label      string
	}{
		{"bgp_wrong_ingress", 6, 64, 179, "bgp:drop"}, {"ospf_wrong_ingress", 89, 1, 0, "ospf:drop"}, {"bfd_wrong_ingress", 17, 255, 3784, "bfd:drop"}, {"vrrp_wrong_ingress", 112, 255, 0, "vrrp:drop"}, {"listener_wrong_zone", 6, 64, 18088, "services:drop"},
	} {
		rawCheck(v.name, helperRequest{Action: "raw", Address: "192.0.2.2", Source: "192.0.2.1", Interface: "p_mgmt", DestinationMAC: macs["mgmt0"], Protocol: v.proto, TTL: v.ttl, Port: v.port}, v.label)
	}
	for _, v := range []struct {
		name, source string
		proto, ttl   uint8
		port         uint16
		label        string
	}{
		{"ospf_outside_source_subnet", "203.0.113.1", 89, 1, 0, "ospf:drop"}, {"bfd_wrong_peer", "192.0.2.3", 17, 255, 3784, "bfd:drop"}, {"vrrp_wrong_peer", "192.0.2.3", 112, 255, 0, "vrrp:drop"}, {"listener_outside_source_cidr", "203.0.113.1", 6, 64, 18088, "services:drop"},
	} {
		rawCheck(v.name, helperRequest{Action: "raw", Address: "192.0.2.2", Source: v.source, Interface: "p_wan", DestinationMAC: macs["eth0"], Protocol: v.proto, TTL: v.ttl, Port: v.port}, v.label)
	}
	captures["open"] = run(ex.NFT, []string{"-j", "-nn", "list", "table", "inet", Table}, nil)
	run(ex.NFT, []string{"-f", "-"}, []byte("table inet external_guard {\n chain input {\n type filter hook input priority 5; policy accept;\n tcp dport 18088 drop;\n }\n}\n"))
	check("external_drop_not_overridden", !client("192.0.2.2:18088", "192.0.2.1", true, 0))
	run(ex.NFT, []string{"delete", "table", "inet", "external_guard"}, nil)
	// Drift, even under our exact owner comment, is not authority to overwrite.
	run(ex.NFT, []string{"add", "rule", "inet", Table, "input", "counter", "comment", "foreign-rule"}, nil)
	check("unexpected_rule_fails_verification", r.backend.Verify(ctx, open) != nil)
	check("unexpected_rule_not_overwritten", r.backend.Apply(ctx, closed) != nil)
	// Remove only the injected rule using its actual handle in this namespace.
	var tree document
	_ = json.Unmarshal(run(ex.NFT, []string{"-j", "-a", "list", "chain", "inet", Table, "input"}, nil), &tree)
	for _, o := range tree.NFT {
		if v, ok := o["rule"].(map[string]any); ok && v["comment"] == "foreign-rule" {
			run(ex.NFT, []string{"delete", "rule", "inet", Table, "input", "handle", fmt.Sprint(v["handle"])}, nil)
		}
	}
	check("guard_snapshot_exact", func() bool { s, e := r.backend.Snapshot(ctx); return e == nil && s.Digest == open.Digest }())
	r.running, r.generation = r.old, 6
	check("compensation_removes_only_guard", r.backend.Restore(ctx, before) == nil)
	check("other_table_unchanged", bytes.Equal(sentinel, run(ex.NFT, []string{"-j", "list", "table", "inet", "ngfw"}, nil)))
	check("reapply_closed", r.backend.Apply(ctx, closed) == nil)
	r.running, r.generation = r.target, 7
	check("reapply_open", r.backend.Apply(ctx, open) == nil)
	snapshot, e := r.backend.Snapshot(ctx)
	if e != nil {
		t.Fatal(e)
	}
	legacy := r.old
	disabledClosed, e := r.backend.Prepare(ctx, r.target, legacy, 8, false)
	if e != nil {
		t.Fatal(e)
	}
	disabledOpen, e := r.backend.Prepare(ctx, r.target, legacy, 8, true)
	if e != nil {
		t.Fatal(e)
	}
	r.journal(t, r.target, legacy, 7, snapshot, disabledClosed, disabledOpen)
	check("disable_closed", r.backend.Apply(ctx, disabledClosed) == nil)
	_ = bgp.Process.Kill()
	_ = proxy.Process.Kill() // stop selected listeners BEFORE removing their admission scope
	r.running, r.generation = legacy, 8
	check("disable_scope_removed", r.backend.Apply(ctx, disabledOpen) == nil)
	check("disable_verify", r.backend.Verify(ctx, disabledOpen) == nil)
	check("only_sentinel_remains", !bytes.Contains(run(ex.NFT, []string{"-j", "list", "tables"}, nil), []byte(Table)))
	check("legacy_table_still_exact", bytes.Equal(sentinel, run(ex.NFT, []string{"-j", "list", "table", "inet", "ngfw"}, nil)))
}
