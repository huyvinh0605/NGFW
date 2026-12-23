// Package body owns request representations and bounded body storage. It has no
// network forwarding or native WAF dependencies.
package body

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
)

var ErrCanonical = errors.New("WEB_REQUEST_MALFORMED")

type Header struct{ Name, Value string }

// Head is produced by the trusted HTTP parser, with approved scheme/authority
// and an origin-form target retaining escaped path/query. It is not an HTTP
// parser and must not be populated from untrusted broker identity headers.
type Head struct {
	Method, Scheme, Authority, Target, Version string
	Headers                                    []Header
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func ascii(s string, tab bool) bool {
	for _, c := range []byte(s) {
		if c == '\t' && tab {
			continue
		}
		if c < 32 || c >= 127 {
			return false
		}
	}
	return true
}

func hop(name string) bool {
	switch name {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length":
		return true
	}
	return strings.HasPrefix(name, "x-sentinel-")
}

// CanonicalHead checks the parser handoff and returns only end-to-end fields.
// Dynamic Connection-nominated application fields are unsupported; dropping
// them silently could make a digest authorize different HTTP semantics.
func CanonicalHead(h Head) ([]Header, error) {
	if !token(h.Method) || h.Scheme != "http" && h.Scheme != "https" || !ascii(h.Authority, false) || h.Authority == "" || strings.ContainsAny(h.Authority, " /?#@\\") || !strings.HasPrefix(h.Target, "/") || !ascii(h.Target, false) || strings.ContainsAny(h.Target, " #") || h.Version != "HTTP/1.1" && h.Version != "HTTP/1.0" || len(h.Headers) > 256 {
		return nil, ErrCanonical
	}
	if len(h.Target) > 16<<10 || len(h.Authority) > 1024 || len(h.Method) > 64 {
		return nil, ErrCanonical
	}
	out := make([]Header, 0, len(h.Headers))
	size, hosts := 0, 0
	for _, v := range h.Headers {
		size += len(v.Name) + len(v.Value)
		if size > 64<<10 || !token(v.Name) || !ascii(v.Value, true) {
			return nil, ErrCanonical
		}
		name := strings.ToLower(v.Name)
		if name == "host" {
			hosts++
			if strings.TrimSpace(v.Value) != h.Authority {
				return nil, ErrCanonical
			}
		}
		if name == "connection" || name == "proxy-connection" {
			for _, option := range strings.Split(v.Value, ",") {
				option = strings.ToLower(strings.TrimSpace(option))
				if option != "close" && option != "keep-alive" {
					return nil, ErrCanonical
				}
			}
		}
		if hop(name) {
			continue
		}
		out = append(out, Header{Name: name, Value: v.Value})
	}
	if hosts != 1 {
		return nil, ErrCanonical
	}
	return out, nil
}

func writeLength(h hash.Hash, n uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	_, _ = h.Write(b[:])
}
func writeField(h hash.Hash, b []byte) { writeLength(h, uint64(len(b))); _, _ = h.Write(b) }

// RawDigest is identical to the Squid HeldAdaptation encoding. All lengths and
// the header count are unsigned 64-bit big-endian, including the prefix field.
// No percent decoding, header sorting, body transcoding or query redaction.
func RawDigest(head Head, entity []byte) (string, error) {
	headers, err := CanonicalHead(head)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, s := range []string{"SENTINEL-WEB-RAW-v1", head.Method, head.Scheme, head.Authority, head.Target, head.Version} {
		writeField(h, []byte(s))
	}
	writeLength(h, uint64(len(headers)))
	for _, v := range headers {
		writeField(h, []byte(v.Name))
		writeField(h, []byte(v.Value))
	}
	writeField(h, entity)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// InspectionDigest binds the private decoded view, immutable profile and
// normalization version separately from the raw replay digest.
func InspectionDigest(head Head, entity []byte, profileDigest, transform string) (string, error) {
	if len(profileDigest) != 64 || strings.Trim(profileDigest, "0123456789abcdef") != "" || transform != "identity-v1" && transform != "gzip-single-member-v1" {
		return "", ErrCanonical
	}
	raw, err := RawDigest(head, entity)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, s := range []string{"SENTINEL-WEB-INSPECTION-v1", profileDigest, transform, raw} {
		writeField(h, []byte(s))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
