package management

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
)

func (a *API) sessionUpdates(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusBadRequest, "INVALID_SESSION_ID", "one session id required")
		return
	}
	after := uint64(0)
	if raw := r.URL.Query().Get("after"); raw != "" {
		var err error
		after, err = strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_CURSOR", "after must be an unsigned sequence")
			return
		}
	}
	client, ok := a.Runtime.(domain.SessionUpdateReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "WATCH_UNAVAILABLE", "engine does not expose session updates")
		return
	}
	page, err := client.ReadSessionUpdates(r.Context(), id, after)
	if err != nil {
		var coded codedRuntimeError
		if errors.Is(err, domain.ErrSessionWatchCapacity) || errors.As(err, &coded) && coded.ErrorCode() == "RESOURCE_EXHAUSTED" {
			writeError(w, http.StatusTooManyRequests, "WATCH_CAPACITY", err.Error())
			return
		}
		writeInspectionReadError(w, err, true)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": page})
}
