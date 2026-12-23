package management

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type ProtectionRuntimeClient interface {
	ProtectionCapabilities(context.Context) (domain.ProtectionCapabilities, error)
	ProtectionHealth(context.Context) (domain.ProtectionHealth, error)
	ProtectionStats(context.Context) (domain.ProtectionStatistics, error)
	ProtectionEvents(context.Context, domain.ProtectionEventQuery) (domain.ProtectionEventPage, error)
}

func (a *API) protectionRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	client, ok := a.Runtime.(ProtectionRuntimeClient)
	if !ok {
		writeError(w, http.StatusNotImplemented, string(domain.ErrProtectionUnsupported), "engine does not expose protection runtime")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var value any
	var err error
	switch r.URL.Path {
	case "/api/v1/protection/capabilities":
		value, err = client.ProtectionCapabilities(ctx)
	case "/api/v1/protection/health":
		value, err = client.ProtectionHealth(ctx)
	case "/api/v1/protection/stats":
		value, err = client.ProtectionStats(ctx)
	case "/api/v1/protection/events":
		var q domain.ProtectionEventQuery
		q, err = parseProtectionQuery(r)
		if err == nil {
			value, err = client.ProtectionEvents(ctx, q)
		}
	default:
		writeError(w, http.StatusNotFound, "NOT_FOUND", "unknown protection endpoint")
		return
	}
	if err != nil {
		writeProtectionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": value})
}

func parseProtectionQuery(r *http.Request) (domain.ProtectionEventQuery, error) {
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		// URL.Query silently discards malformed pairs. That must not turn a
		// broken cursor into a successful read from sequence zero.
		return domain.ProtectionEventQuery{}, domain.ErrProtectionQuery
	}
	for key, values := range v {
		if len(values) != 1 {
			return domain.ProtectionEventQuery{}, domain.ErrProtectionQuery
		}
		switch key {
		case "stream_id", "after", "limit", "session_id", "kind":
		default:
			return domain.ProtectionEventQuery{}, domain.ErrProtectionQuery
		}
	}
	q := domain.ProtectionEventQuery{StreamID: v.Get("stream_id"), Limit: 50, SessionID: v.Get("session_id"), Kind: v.Get("kind")}
	if raw, ok := v["after"]; ok {
		var err error
		q.After, err = strconv.ParseUint(raw[0], 10, 64)
		if err != nil || strconv.FormatUint(q.After, 10) != raw[0] {
			return q, domain.ErrProtectionQuery
		}
	}
	if raw, ok := v["limit"]; ok {
		n, err := strconv.ParseUint(raw[0], 10, 32)
		if err != nil {
			return q, domain.ErrProtectionQuery
		}
		q.Limit = uint32(n)
	}
	return q, q.Validate()
}

func writeProtectionError(w http.ResponseWriter, err error) {
	code := string(domain.ErrProtectionUnavailable)
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		switch c := coded.ErrorCode(); c {
		case string(domain.ErrProtectionQuery), string(domain.ErrProtectionUnsupported), string(domain.ErrProtectionCapacity), "DEADLINE_EXCEEDED":
			code = c
		}
	}
	status := http.StatusServiceUnavailable
	switch code {
	case string(domain.ErrProtectionQuery):
		status = http.StatusBadRequest
	case string(domain.ErrProtectionUnsupported):
		status = http.StatusNotImplemented
	}
	if errors.Is(err, context.DeadlineExceeded) || code == "DEADLINE_EXCEEDED" {
		status, code = http.StatusGatewayTimeout, "PROTECTION_TIMEOUT"
	}
	// Do not return transport paths or unbounded upstream error text to the UI.
	writeError(w, status, code, "protection runtime read failed")
}
