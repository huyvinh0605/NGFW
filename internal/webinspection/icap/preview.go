package icap

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	for _, part := range []string{"password", "passwd", "passphrase", "pwd", "secret", "token", "authorization", "cookie", "credential", "apikey", "api_key", "api-key", "private_key"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

func redactJSON(node any, redacted *bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if sensitiveKey(k) {
				v[k] = "[REDACTED]"
				*redacted = true
			} else {
				redactJSON(child, redacted)
			}
		}
	case []any:
		for _, child := range v {
			redactJSON(child, redacted)
		}
	}
}

func previewBody(head body.Head, data []byte) *domain.RequestBodyPreview {
	p := &domain.RequestBodyPreview{Format: "unsupported"}
	if len(data) == 0 {
		p.Format = "empty"
		return p
	}
	var media string
	for _, h := range head.Headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			if media != "" {
				return p
			}
			var err error
			media, _, err = mime.ParseMediaType(h.Value)
			if err != nil {
				return p
			}
		}
	}
	var value string
	switch {
	case media == "application/x-www-form-urlencoded":
		if len(data) > 64<<10 {
			return p
		}
		var lines []string
		for _, pair := range strings.Split(string(data), "&") {
			key, val, _ := strings.Cut(pair, "=")
			k, ke := url.QueryUnescape(key)
			v, ve := url.QueryUnescape(val)
			if ke != nil || ve != nil || !utf8.ValidString(k) || !utf8.ValidString(v) {
				return p
			}
			if sensitiveKey(k) {
				v = "[REDACTED]"
				p.Redacted = true
			}
			lines = append(lines, k+" = "+v)
		}
		value = strings.Join(lines, "\n")
		p.Format = "form"
	case media == "application/json" || strings.HasSuffix(media, "+json"):
		if len(data) > 64<<10 || !json.Valid(data) {
			return p
		}
		var obj any
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		if d.Decode(&obj) != nil {
			return p
		}
		redactJSON(obj, &p.Redacted)
		b, err := json.MarshalIndent(obj, "", "  ")
		if err != nil {
			return p
		}
		value = string(b)
		p.Format = "json"
	case strings.HasPrefix(media, "text/"):
		if !utf8.Valid(data) {
			return p
		}
		p.Format = "text"
		if len(data) > 4096 {
			data = data[:4096]
			p.Truncated = true
		}
		value = string(data)
	default:
		return p
	}
	if len(value) > 4096 {
		value = value[:4096]
		p.Truncated = true
	}
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	p.Text = value
	return p
}
