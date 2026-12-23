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

type NetworkServicesRuntimeClient interface {
	NetworkServicesStatus(context.Context, domain.NetworkStatusQuery) (domain.NetworkStatusPage, error)
	NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error)
}

func (a *API) networkServicesCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	if r.URL.RawQuery != "" {
		writeNetworkServicesReadError(w, domain.ErrNetworkStatusQuery)
		return
	}
	client, ok := a.Runtime.(NetworkServicesRuntimeClient)
	if !ok {
		writeNetworkServicesReadError(w, domain.ErrNetworkServicesUnsupported)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	value, err := client.NetworkServicesCapabilities(ctx)
	if err != nil {
		writeNetworkServicesReadError(w, err)
		return
	}
	if err = domain.ValidateNetworkServicesCapabilities(value); err != nil {
		writeNetworkServicesReadError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": value})
}

func parseNetworkStatusQuery(r *http.Request) (domain.NetworkStatusQuery, error) {
	values, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		return domain.NetworkStatusQuery{}, domain.ErrNetworkStatusQuery
	}
	for key, vs := range values {
		if len(vs) != 1 {
			return domain.NetworkStatusQuery{}, domain.ErrNetworkStatusQuery
		}
		switch key {
		case "subsystem", "view", "filter", "cursor", "limit":
		default:
			return domain.NetworkStatusQuery{}, domain.ErrNetworkStatusQuery
		}
	}
	q := domain.NetworkStatusQuery{Subsystem: values.Get("subsystem"), View: values.Get("view"), Filter: values.Get("filter"), Cursor: values.Get("cursor")}
	if raw, ok := values["limit"]; ok {
		limit, err := strconv.Atoi(raw[0])
		if err != nil || limit < 1 {
			return q, domain.ErrNetworkStatusQuery
		}
		q.Limit = limit
	}
	return domain.NormalizeNetworkStatusQuery(q)
}

func (a *API) networkServicesStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	q, err := parseNetworkStatusQuery(r)
	if err != nil {
		writeNetworkServicesReadError(w, err)
		return
	}
	client, ok := a.Runtime.(NetworkServicesRuntimeClient)
	if !ok {
		writeNetworkServicesReadError(w, domain.ErrNetworkServicesUnsupported)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	value, err := client.NetworkServicesStatus(ctx, q)
	if err != nil {
		writeNetworkServicesReadError(w, err)
		return
	}
	if err = domain.ValidateNetworkStatusPage(q, value); err != nil {
		writeNetworkServicesReadError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": value})
}

func writeNetworkServicesReadError(w http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, string(domain.ErrNetworkStatusUnavailable)
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		switch coded.ErrorCode() {
		case string(domain.ErrNetworkStatusQuery):
			status, code = http.StatusBadRequest, coded.ErrorCode()
		case string(domain.ErrNetworkCursorExpired):
			status, code = http.StatusConflict, coded.ErrorCode()
		case string(domain.ErrNetworkStatusCapacity):
			status, code = http.StatusTooManyRequests, coded.ErrorCode()
		case string(domain.ErrNetworkServicesUnsupported):
			code = coded.ErrorCode()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		status, code = http.StatusGatewayTimeout, "DEADLINE_EXCEEDED"
	}
	// The API never exposes daemon output, paths, configs or transport diagnostics.
	writeError(w, status, code, code)
}
