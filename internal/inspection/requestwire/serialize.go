// Package requestwire serializes the bounded normalized inspection view.
// It does not build packets, open sockets or write files.
package requestwire

import (
	"bytes"
	"errors"
	"github.com/kltngfw/ngfw/internal/inspection"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	maxBodyBytes   = 4 << 20
	maxHeaderBytes = 64 << 10
	maxURLBytes    = 16 << 10
)

var ErrInvalidRequest = errors.New("REQUEST_PCAP_INVALID_REQUEST")
var ErrCaptureLimit = errors.New("REQUEST_PCAP_CAPTURE_LIMIT")

type requestLayout struct {
	uri                       string
	headerBytes, payloadBytes int
}

func Serialize(r inspection.GateHTTPRequest) ([]byte, error) {
	layout, err := measureRequest(r)
	if err != nil {
		return nil, err
	}
	return serializeRequest(r, layout), nil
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

// Size bounds serializer scratch allocation before constructing the payload.
type Size struct{ ScratchBytes int }

func Measure(r inspection.GateHTTPRequest) (Size, error) {
	l, err := measureRequest(r)
	if err != nil {
		return Size{}, err
	}
	return Size{ScratchBytes: l.payloadBytes + len(r.Headers)*32 + 4096}, nil
}
