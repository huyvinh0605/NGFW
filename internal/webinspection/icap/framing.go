// Package icap implements the bounded REQMOD-only transport. It never opens an
// origin connection or grants permission to Squid's upstream writer.
package icap

import (
	"bufio"
	"errors"
	"io"
	"strconv"
	"strings"
)

var ErrFraming = errors.New("WEB_ICAP_MALFORMED")

type Limits struct {
	ServiceURI                                   string
	HTTPHeaderBytes, HTTPHeaderFields, BodyBytes int
}

func (l Limits) valid() bool {
	return strings.HasPrefix(l.ServiceURI, "icap://127.0.0.1:") && strings.HasSuffix(l.ServiceURI, "/sentinel/reqmod/v1") &&
		!strings.ContainsAny(l.ServiceURI, "\r\n\t ?#") && l.HTTPHeaderBytes > 0 && l.HTTPHeaderBytes <= 64<<10 &&
		l.HTTPHeaderFields > 0 && l.HTTPHeaderFields <= 256 && l.BodyBytes > 0 && l.BodyBytes <= 1<<20
}

type Envelope struct {
	Method, Ticket string
	HeaderBytes    int
	HasBody        bool
}

// readLine bounds allocation even when bufio was constructed with a tiny
// buffer. Bare LF and obsolete folding are never silently normalized.
func readLine(r *bufio.Reader, maximum int) (string, error) {
	if maximum < 2 {
		return "", ErrFraming
	}
	line := make([]byte, 0, min(maximum, 128))
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > maximum-len(line) {
			return "", ErrFraming
		}
		line = append(line, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil || len(line) < 2 || line[len(line)-2] != '\r' {
			return "", ErrFraming
		}
		for _, c := range line[:len(line)-2] {
			if c < 32 && c != '\t' || c >= 127 {
				return "", ErrFraming
			}
		}
		return string(line[:len(line)-2]), nil
	}
}

func field(line string) (string, string, error) {
	name, value, ok := strings.Cut(line, ":")
	if !ok || name == "" {
		return "", "", ErrFraming
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c)) {
			return "", "", ErrFraming
		}
	}
	return strings.ToLower(name), strings.Trim(value, " \t"), nil
}

func decimal(s string, max uint64) (uint64, error) {
	if s == "" || len(s) > 20 {
		return 0, ErrFraming
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, ErrFraming
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > max {
		return 0, ErrFraming
	}
	return n, nil
}

func ReadEnvelope(r *bufio.Reader, l Limits) (Envelope, error) {
	if r == nil || !l.valid() {
		return Envelope{}, ErrFraming
	}
	line, err := readLine(r, 8192)
	if err != nil {
		return Envelope{}, err
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[1] != l.ServiceURI || parts[2] != "ICAP/1.0" || parts[0] != "OPTIONS" && parts[0] != "REQMOD" {
		return Envelope{}, ErrFraming
	}
	e := Envelope{Method: parts[0]}
	total := len(line) + 2
	headers := make(map[string]string)
	for count := 0; ; count++ {
		line, err = readLine(r, min(8192, (16<<10)-total))
		if err != nil {
			return Envelope{}, err
		}
		total += len(line) + 2
		if line == "" {
			break
		}
		if count >= 64 {
			return Envelope{}, ErrFraming
		}
		name, value, err := field(line)
		if err != nil {
			return Envelope{}, err
		}
		if _, exists := headers[name]; exists {
			return Envelope{}, ErrFraming
		}
		switch name {
		case "host", "encapsulated", "connection", "user-agent", "date", "allow", "x-sentinel-ticket":
		default:
			return Envelope{}, ErrFraming
		}
		headers[name] = value
	}
	if headers["host"] == "" {
		return Envelope{}, ErrFraming
	}
	if v, exists := headers["connection"]; exists && v != "close" && v != "keep-alive" {
		return Envelope{}, ErrFraming
	}
	if e.Method == "OPTIONS" {
		// Squid 7.8 OptXact omits Encapsulated for a bodyless OPTIONS.
		if headers["encapsulated"] != "" && headers["encapsulated"] != "null-body=0" || headers["x-sentinel-ticket"] != "" {
			return Envelope{}, ErrFraming
		}
		return e, nil
	}
	e.Ticket = headers["x-sentinel-ticket"]
	if len(e.Ticket) != 32 || strings.Trim(e.Ticket, "0123456789abcdef") != "" {
		return Envelope{}, ErrFraming
	}
	sections := strings.Split(headers["encapsulated"], ",")
	if len(sections) != 2 || strings.TrimSpace(sections[0]) != "req-hdr=0" {
		return Envelope{}, ErrFraming
	}
	name, offset, ok := strings.Cut(strings.TrimSpace(sections[1]), "=")
	if !ok || name != "req-body" && name != "null-body" {
		return Envelope{}, ErrFraming
	}
	n, err := decimal(offset, uint64(l.HTTPHeaderBytes))
	if err != nil || n < 4 {
		return Envelope{}, ErrFraming
	}
	e.HeaderBytes = int(n)
	e.HasBody = name == "req-body"
	return e, nil
}

// EntityReader consumes exactly one RFC 3507 entity and leaves any subsequent
// transaction untouched. Extension/trailer/preview support is intentionally not
// advertised. A normal 0 CRLF CRLF is required before Complete becomes true.
type EntityReader struct {
	r                                           *bufio.Reader
	remaining, total, maximum, overhead, chunks int
	needCRLF, complete                          bool
	err                                         error
}

func NewEntityReader(r *bufio.Reader, e Envelope, l Limits) (*EntityReader, error) {
	if r == nil || !l.valid() || e.Method != "REQMOD" {
		return nil, ErrFraming
	}
	return &EntityReader{r: r, maximum: l.BodyBytes, complete: !e.HasBody}, nil
}
func (r *EntityReader) Complete() bool { return r.complete && r.err == nil }
func (r *EntityReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.complete {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	fail := func() (int, error) { r.err = ErrFraming; return 0, r.err }
	if r.remaining == 0 {
		if r.needCRLF {
			var delimiter [2]byte
			if _, err := io.ReadFull(r.r, delimiter[:]); err != nil || delimiter != [2]byte{'\r', '\n'} {
				return fail()
			}
			r.overhead += 2
			r.needCRLF = false
		}
		line, err := readLine(r.r, min(8192, (128<<10)-r.overhead))
		if err != nil {
			return fail()
		}
		r.overhead += len(line) + 2
		r.chunks++
		if r.chunks > r.maximum+1 || len(line) == 0 || len(line) > 16 {
			return fail()
		}
		for _, c := range line {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return fail()
			}
		}
		n, err := strconv.ParseUint(line, 16, 64)
		if err != nil || n > uint64(r.maximum-r.total) {
			return fail()
		}
		if n == 0 {
			line, err = readLine(r.r, min(8192, (128<<10)-r.overhead))
			if err != nil || line != "" {
				return fail()
			}
			r.overhead += 2
			r.complete = true
			return 0, io.EOF
		}
		r.remaining = int(n)
	}
	n, err := r.r.Read(p[:min(len(p), r.remaining)])
	r.remaining -= n
	r.total += n
	if err != nil {
		r.err = ErrFraming
		return n, r.err
	}
	if r.remaining == 0 {
		r.needCRLF = true
	}
	return n, nil
}
