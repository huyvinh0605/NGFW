package icap

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

// ReadHTTPHead uses net/http as the HTTP request parser. The bounded lexical
// pass preserves header order/duplicates for the digest and rejects ambiguity
// that net/http deliberately tolerates (e.g. CL together with TE). It does not
// parse the entity again: ICAP framing owns those bytes.
func ReadHTTPHead(r *bufio.Reader, e Envelope, l Limits, approvedScheme string) (body.Head, *uint64, error) {
	bad := func() (body.Head, *uint64, error) { return body.Head{}, nil, ErrFraming }
	if r == nil || !l.valid() || e.Method != "REQMOD" || e.HeaderBytes < 4 || e.HeaderBytes > l.HTTPHeaderBytes || approvedScheme != "" && approvedScheme != "http" && approvedScheme != "https" {
		return bad()
	}
	raw := make([]byte, e.HeaderBytes)
	if _, err := io.ReadFull(r, raw); err != nil {
		return bad()
	}
	if !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
		return bad()
	}
	lex := bufio.NewReader(bytes.NewReader(raw))
	if _, err := readLine(lex, 8192); err != nil {
		return bad()
	}
	headers := make([]body.Header, 0, min(l.HTTPHeaderFields, 16))
	single := map[string]string{}
	for {
		line, err := readLine(lex, 8192)
		if err != nil {
			return bad()
		}
		if line == "" {
			break
		}
		if len(headers) >= l.HTTPHeaderFields {
			return bad()
		}
		name, value, err := field(line)
		if err != nil {
			return bad()
		}
		if strings.HasPrefix(name, "x-sentinel-") {
			return bad()
		}
		switch name {
		case "upgrade", "trailer":
			return bad()
		case "host", "content-length", "transfer-encoding", "content-encoding":
			if _, exists := single[name]; exists || value == "" {
				return bad()
			}
			single[name] = value
		}
		headers = append(headers, body.Header{Name: name, Value: value})
	}
	if _, err := lex.ReadByte(); err != io.EOF {
		return bad()
	}
	if single["host"] == "" || single["content-length"] != "" && single["transfer-encoding"] != "" {
		return bad()
	}
	if te := single["transfer-encoding"]; te != "" && (te != "chunked" || !e.HasBody) {
		return bad()
	}
	var length *uint64
	if cl := single["content-length"]; cl != "" {
		n, err := decimal(cl, uint64(l.BodyBytes))
		if err != nil || !e.HasBody && n != 0 {
			return bad()
		}
		length = &n
	} else if !e.HasBody {
		zero := uint64(0)
		length = &zero
	}
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil || request.Method == http.MethodConnect || request.URL == nil || request.URL.User != nil || request.URL.Fragment != "" {
		return bad()
	}
	// An empty argument is used only before ClaimICAP: require absolute-form
	// and treat the parsed scheme as a claim until its digest and the broker's
	// immutable connection context have both been checked.
	if approvedScheme == "" {
		if !request.URL.IsAbs() {
			return bad()
		}
		approvedScheme = request.URL.Scheme
	}
	if request.URL.IsAbs() && (request.URL.Scheme != approvedScheme || request.URL.Host != single["host"]) {
		return bad()
	}
	head := body.Head{Method: request.Method, Scheme: approvedScheme, Authority: single["host"], Target: request.URL.RequestURI(), Version: request.Proto, Headers: headers}
	if _, err := body.CanonicalHead(head); err != nil {
		return bad()
	}
	return head, length, nil
}
