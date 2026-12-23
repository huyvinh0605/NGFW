package icap

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

// Decision is populated only from the authenticated engine result. ICAP 200
// transports an approved representation; it is never an upstream write permit.
type Decision struct {
	Action, DecisionID, PendingTicket, RawDigest string
	EntityBytes                                  uint64
	BlockStatus                                  int
}

func (d Decision) Validate() error { return validateDecision(d) }

func validateDecision(d Decision) error {
	if !domain.ValidGateInstanceID(d.DecisionID) {
		return ErrFraming
	}
	if d.Action == "BLOCK" {
		if d.PendingTicket != "" {
			return ErrFraming
		}
		switch d.BlockStatus {
		case 400, 403, 413, 503:
			return nil
		default:
			return ErrFraming
		}
	}
	if d.Action != "ALLOW" || !domain.ValidGateInstanceID(d.PendingTicket) || len(d.RawDigest) != 64 || strings.Trim(d.RawDigest, "0123456789abcdef") != "" || d.BlockStatus != 0 {
		return ErrFraming
	}
	return nil
}

func writeString(w io.Writer, s string) error {
	n, err := io.WriteString(w, s)
	if err != nil {
		return err
	}
	if n != len(s) {
		return io.ErrShortWrite
	}
	return nil
}
func writeBytes(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

func WriteOptions(w io.Writer, tag string) error {
	if len(tag) != 64 || strings.Trim(tag, "0123456789abcdef") != "" {
		return ErrFraming
	}
	return writeString(w, "ICAP/1.0 200 OK\r\nMethods: REQMOD\r\nISTag: \""+tag+"\"\r\nOptions-TTL: 60\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n")
}

func WriteDecision(w io.Writer, d Decision, h *body.HeldRequest, tag string) error {
	if err := validateDecision(d); err != nil {
		return err
	}
	if w == nil || !domain.ValidGateInstanceID(d.DecisionID) || len(tag) != 64 || strings.Trim(tag, "0123456789abcdef") != "" {
		return ErrFraming
	}
	if d.Action == "BLOCK" {
		var reason string
		switch d.BlockStatus {
		case 400:
			reason = "Bad Request"
		case 403:
			reason = "Forbidden"
		case 413:
			reason = "Content Too Large"
		case 503:
			reason = "Service Unavailable"
		default:
			return ErrFraming
		}
		response := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n", d.BlockStatus, reason)
		return writeString(w, fmt.Sprintf("ICAP/1.0 200 OK\r\nISTag: \"%s\"\r\nEncapsulated: res-hdr=0, null-body=%d\r\nConnection: close\r\n\r\n%s", tag, len(response), response))
	}
	if d.Action != "ALLOW" || h == nil || !domain.ValidGateInstanceID(d.PendingTicket) {
		return ErrFraming
	}
	digest, size, err := h.Digest()
	if err != nil {
		return err
	}
	if digest != d.RawDigest || size != d.EntityBytes {
		return ErrFraming
	}
	return h.VisitRaw(func(head body.Head, raw []byte) error {
		// Squid's ICAP parser expects absolute-form. Its protected serializer
		// converts to origin-form later, using the same canonical binding.
		headers, err := body.CanonicalHead(head)
		if err != nil {
			return err
		}
		var encoded strings.Builder
		fmt.Fprintf(&encoded, "%s %s://%s%s %s\r\n", head.Method, head.Scheme, head.Authority, head.Target, head.Version)
		for _, header := range headers {
			fmt.Fprintf(&encoded, "%s: %s\r\n", header.Name, header.Value)
		}
		fmt.Fprintf(&encoded, "Content-Length: %d\r\n\r\n", len(raw))
		section := "req-body="
		if len(raw) == 0 {
			section = "null-body="
		}
		prefix := fmt.Sprintf("ICAP/1.0 200 OK\r\nISTag: \"%s\"\r\nX-Sentinel-Decision-Id: %s\r\nX-Sentinel-Pending-Ticket: %s\r\nX-Sentinel-Raw-Digest: %s\r\nX-Sentinel-Entity-Bytes: %d\r\nEncapsulated: req-hdr=0, %s%d\r\nConnection: close\r\n\r\n", tag, d.DecisionID, d.PendingTicket, digest, len(raw), section, encoded.Len())
		if err = writeString(w, prefix); err != nil {
			return err
		}
		if err = writeString(w, encoded.String()); err != nil {
			return err
		}
		if len(raw) == 0 {
			return nil
		}
		for len(raw) > 0 {
			n := min(len(raw), 16<<10)
			if err = writeString(w, strconv.FormatInt(int64(n), 16)+"\r\n"); err != nil {
				return err
			}
			if err = writeBytes(w, raw[:n]); err != nil {
				return err
			}
			if err = writeString(w, "\r\n"); err != nil {
				return err
			}
			raw = raw[n:]
		}
		return writeString(w, "0\r\n\r\n")
	})
}
