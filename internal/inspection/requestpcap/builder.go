// Package requestpcap builds a finite, deterministic HTTP/1.1-equivalent TCP
// conversation for request-signature inspection. It never opens a file or
// derives a path from request data.
package requestpcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/inspection"
)

const (
	maxBodyBytes    = 4 << 20
	maxHeaderBytes  = 64 << 10
	maxURLBytes     = 16 << 10
	maxCaptureBytes = 6 << 20
	segmentBytes    = 1200
	clientSequence  = uint32(1000)
	serverSequence  = uint32(5000)
)

var ErrInvalidRequest = errors.New("REQUEST_PCAP_INVALID_REQUEST")
var ErrCaptureLimit = errors.New("REQUEST_PCAP_CAPTURE_LIMIT")

type FlowTuple struct {
	ClientIP   netip.Addr
	ClientPort uint16
	ServerIP   netip.Addr
	ServerPort uint16
}

// SyntheticTuple returns the exact packet tuple encoded for a worker job.
// T22 uses it to reject EVE records from a different job or stale flow.
func SyntheticTuple(flowID uint32) FlowTuple {
	return FlowTuple{
		ClientIP:   netip.AddrFrom4([4]byte{198, 18 | byte(flowID>>31), byte(flowID >> 23), byte(flowID >> 15)}),
		ClientPort: uint16(1024 + (flowID & 0x7fff)),
		ServerIP:   netip.AddrFrom4([4]byte{192, 168, 0, 10}), ServerPort: 80,
	}
}

// Build produces linktype Ethernet (DLT_EN10MB), IPv4, TCP and a complete
// three-way handshake, request, empty HTTP response and bidirectional close.
// The caller supplies a distinct flowID for every job handled by one Suricata
// process. All 32 bits are encoded in the synthetic client IP/port tuple, so
// live worker jobs cannot reuse a tuple until the counter wraps. A worker must
// fail closed or restart its Suricata process before that wrap.
// Size gives exact capture bytes and an upper bound on temporary builder bytes.
type Size struct {
	CaptureBytes int
	ScratchBytes int
}

const syntheticResponse = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

type requestLayout struct {
	uri          string
	headerBytes  int
	payloadBytes int
}

// Measure validates lengths without copying the body or constructing packets.
// The same layout is used by Build so admission precedes expensive allocations.
func Measure(request inspection.GateHTTPRequest) (Size, error) {
	layout, err := measureRequest(request)
	if err != nil {
		return Size{}, err
	}
	return captureSize(layout, len(request.Headers))
}

func captureSize(layout requestLayout, headers int) (Size, error) {
	segments := (layout.payloadBytes + segmentBytes - 1) / segmentBytes
	capture := 24 + (9+2*segments)*70 + layout.payloadBytes + len(syntheticResponse)
	if capture > maxCaptureBytes {
		return Size{}, ErrCaptureLimit
	}
	return Size{CaptureBytes: capture, ScratchBytes: layout.payloadBytes + headers*32 + 4096}, nil
}

func Build(request inspection.GateHTTPRequest, flowID uint32) ([]byte, error) {
	layout, err := measureRequest(request)
	if err != nil {
		return nil, err
	}
	size, err := captureSize(layout, len(request.Headers))
	if err != nil {
		return nil, err
	}
	payload := serializeRequest(request, layout)
	pcap := make([]byte, size.CaptureBytes)
	binary.LittleEndian.PutUint32(pcap, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(pcap[4:], 2)
	binary.LittleEndian.PutUint16(pcap[6:], 4)
	binary.LittleEndian.PutUint32(pcap[16:], 65535)
	binary.LittleEndian.PutUint32(pcap[20:], 1)
	clientSeq, serverSeq := clientSequence, serverSequence
	packetNumber := uint32(0)
	offset := 24
	write := func(fromClient bool, flags byte, data []byte) {
		seq, ack := serverSeq, clientSeq
		if fromClient {
			seq, ack = clientSeq, serverSeq
		}
		length := 54 + len(data)
		record := pcap[offset : offset+16+length]
		binary.LittleEndian.PutUint32(record, 1+packetNumber/1000)
		binary.LittleEndian.PutUint32(record[4:], packetNumber%1000*1000)
		binary.LittleEndian.PutUint32(record[8:], uint32(length))
		binary.LittleEndian.PutUint32(record[12:], uint32(length))
		fillPacket(record[16:], fromClient, flowID, uint16(packetNumber+1), seq, ack, flags, data)
		offset += 16 + length
		packetNumber++
		advance := uint32(len(data))
		if flags&0x03 != 0 {
			advance++
		}
		if fromClient {
			clientSeq += advance
		} else {
			serverSeq += advance
		}
	}
	write(true, 0x02, nil)
	write(false, 0x12, nil)
	write(true, 0x10, nil)
	for len(payload) != 0 {
		length := min(len(payload), segmentBytes)
		write(true, 0x18, payload[:length])
		payload = payload[length:]
		if len(payload) != 0 {
			// Keep the synthetic sender inside the advertised TCP receive
			// window even when inspecting a multi-megabyte decoded body.
			write(false, 0x10, nil)
		}
	}
	write(false, 0x10, nil)
	write(false, 0x18, []byte(syntheticResponse))
	write(true, 0x10, nil)
	write(true, 0x11, nil)
	write(false, 0x10, nil)
	write(false, 0x11, nil)
	write(true, 0x10, nil)
	return pcap, nil
}

func measureRequest(request inspection.GateHTTPRequest) (requestLayout, error) {
	if len(request.Method) > 64 || !token(request.Method) || !validHost(request.Host) || len(request.Body) > maxBodyBytes || len(request.Headers) > 256 {
		return requestLayout{}, ErrInvalidRequest
	}
	path := request.Path
	if path == "" {
		path = "/"
	}
	if len(path) > maxURLBytes || len(request.RawQuery) > maxURLBytes || len(path)+len(request.RawQuery)+1 > maxURLBytes {
		return requestLayout{}, ErrCaptureLimit
	}
	if !strings.HasPrefix(path, "/") || !singleLine(path) || !singleLine(request.RawQuery) {
		return requestLayout{}, ErrInvalidRequest
	}
	uri := path
	if request.RawQuery != "" {
		uri += "?" + request.RawQuery
	}
	if !ascii(uri) {
		return requestLayout{}, ErrInvalidRequest
	}
	headerBytes := len(request.Method) + 1 + len(uri) + len(" HTTP/1.1\r\nHost: ") + len(request.Host) + 2
	headerBytes += len("Content-Length: ") + len(strconv.Itoa(len(request.Body))) + len("\r\nConnection: close\r\n\r\n")
	for key, values := range request.Headers {
		if len(key) > 256 || !token(key) {
			return requestLayout{}, ErrInvalidRequest
		}
		if excludedHeader(key) {
			continue
		}
		for _, value := range values {
			if !singleLine(value) {
				return requestLayout{}, ErrInvalidRequest
			}
			if len(value) > maxHeaderBytes || headerBytes+len(key)+len(value)+4 > maxHeaderBytes {
				return requestLayout{}, ErrCaptureLimit
			}
			headerBytes += len(key) + len(value) + 4
		}
	}
	if headerBytes > maxHeaderBytes {
		return requestLayout{}, ErrCaptureLimit
	}
	return requestLayout{uri: uri, headerBytes: headerBytes, payloadBytes: headerBytes + len(request.Body)}, nil
}

func serializeRequest(request inspection.GateHTTPRequest, layout requestLayout) []byte {
	wire := bytes.NewBuffer(make([]byte, 0, layout.payloadBytes))
	wire.WriteString(request.Method + " " + layout.uri + " HTTP/1.1\r\nHost: " + request.Host + "\r\n")
	keys := make([]string, 0, len(request.Headers))
	for key := range request.Headers {
		if !excludedHeader(key) {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := strings.ToLower(keys[i]), strings.ToLower(keys[j])
		if left == right {
			return keys[i] < keys[j]
		}
		return left < right
	})
	for _, key := range keys {
		for _, value := range request.Headers[key] {
			wire.WriteString(http.CanonicalHeaderKey(key) + ": " + value + "\r\n")
		}
	}
	wire.WriteString("Content-Length: " + strconv.Itoa(len(request.Body)) + "\r\nConnection: close\r\n\r\n")
	wire.Write(request.Body)
	return wire.Bytes()
}

func semanticRequest(request inspection.GateHTTPRequest) ([]byte, error) {
	layout, err := measureRequest(request)
	if err != nil {
		return nil, err
	}
	return serializeRequest(request, layout), nil
}

func excludedHeader(key string) bool {
	key = strings.ToLower(key)
	switch key {
	case "host", "content-length", "content-encoding", "transfer-encoding", "connection", "proxy-connection", "keep-alive", "te", "trailer", "upgrade", "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key":
		return true
	}
	return strings.Contains(key, "token") || strings.Contains(key, "secret") || strings.Contains(key, "password")
}

func token(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func singleLine(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func ascii(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}

func validHost(host string) bool {
	return host != "" && len(host) <= 255 && singleLine(host) && ascii(host) && !strings.ContainsAny(host, " /?#@\\")
}

func fillPacket(packet []byte, fromClient bool, flowID uint32, identifier uint16, seq, ack uint32, flags byte, payload []byte) {
	var sourceIP, destinationIP [4]byte
	var sourcePort, destinationPort uint16
	var sourceMAC, destinationMAC [6]byte
	flow := SyntheticTuple(flowID)
	clientIP := flow.ClientIP.As4()
	clientPort := flow.ClientPort
	serverIP := flow.ServerIP.As4()
	if fromClient {
		sourceIP, destinationIP = clientIP, serverIP
		sourcePort, destinationPort = clientPort, 80
		sourceMAC, destinationMAC = [6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2}
	} else {
		sourceIP, destinationIP = serverIP, clientIP
		sourcePort, destinationPort = 80, clientPort
		sourceMAC, destinationMAC = [6]byte{2, 0, 0, 0, 0, 2}, [6]byte{2, 0, 0, 0, 0, 1}
	}
	copy(packet[0:6], destinationMAC[:])
	copy(packet[6:12], sourceMAC[:])
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)
	ip := packet[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	binary.BigEndian.PutUint16(ip[4:6], identifier)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8], ip[9] = 64, 6
	copy(ip[12:16], sourceIP[:])
	copy(ip[16:20], destinationIP[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	tcp := packet[34:]
	binary.BigEndian.PutUint16(tcp[0:2], sourcePort)
	binary.BigEndian.PutUint16(tcp[2:4], destinationPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12], tcp[13] = 0x50, flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(tcp[20:], payload)
	var pseudo [12]byte
	copy(pseudo[0:4], sourceIP[:])
	copy(pseudo[4:8], destinationIP[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	sum := checksumSum(pseudo[:]) + checksumSum(tcp)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
}

func checksum(data []byte) uint16 {
	sum := checksumSum(data)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func checksumSum(data []byte) uint32 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return sum
}
