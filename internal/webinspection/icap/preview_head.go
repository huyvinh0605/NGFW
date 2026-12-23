package icap

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

// Preserve escaped query spelling/order except sensitive values. Malformed
// queries are withheld instead of leaking an undecodable credential key.
func previewTarget(target string) (string, bool) {
	base, query, present := strings.Cut(target, "?")
	if !present {
		return target, false
	}
	redacted := false
	pairs := strings.Split(query, "&")
	for i, pair := range pairs {
		key, _, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(key)
		if err != nil || strings.Contains(pair, ";") {
			return base + "?[REDACTED]", true
		}
		if sensitiveKey(name) {
			pairs[i] = key + "=[REDACTED]"
			redacted = true
		}
	}
	return base + "?" + strings.Join(pairs, "&"), redacted
}

func previewLimit(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	s = s[:limit]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s, true
}

// Capture the parsed ICAP head before WAF normalization removes hop headers
// or adjusts Content-Length. It is not a byte-for-byte client packet capture.
func previewHead(head body.Head) *domain.RequestHeadPreview {
	target, redacted := previewTarget(head.Target)
	p := &domain.RequestHeadPreview{Redacted: redacted}
	p.RequestLine, p.LineTruncated = previewLimit(head.Method+" "+target+" "+head.Version, 4096)
	var lines []string
	for _, h := range head.Headers {
		value := h.Value
		if sensitiveKey(h.Name) || strings.HasPrefix(strings.ToLower(h.Name), "x-sentinel-") {
			value = "[REDACTED]"
			p.Redacted = true
		} else if strings.EqualFold(h.Name, "Referer") {
			// A referrer can also contain userinfo or credentials in its query.
			u, err := url.Parse(value)
			if err != nil {
				value = "[REDACTED]"
				p.Redacted = true
			} else {
				if u.User != nil {
					u.User = url.User("[REDACTED]")
					p.Redacted = true
				}
				var changed bool
				value, changed = previewTarget(u.String())
				p.Redacted = p.Redacted || changed
			}
		}
		lines = append(lines, h.Name+": "+value)
	}
	p.Headers, p.HeadersTruncated = previewLimit(strings.Join(lines, "\n"), 8192)
	return p
}
