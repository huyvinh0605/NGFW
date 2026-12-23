package management

import (
	"context"
	"net/http"
	"time"
)

func (a *API) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "METHOD_NOT_ALLOWED", "GET required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	result := map[string]any{"sampled_at": time.Now().UTC(), "counters": nil, "resources": nil}
	issues := map[string]string{}
	if a.Telemetry != nil {
		result["resources"] = a.Telemetry.Snapshot()
	} else {
		issues["resources"] = "host collector unavailable"
	}
	if a.Runtime == nil {
		issues["runtime"] = "engine unavailable"
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		stats, err := a.Runtime.SessionStats(ctx)
		if err != nil {
			issues["runtime"] = "engine statistics unavailable"
		} else if stats.Dashboard == nil {
			issues["runtime"] = "engine needs dashboard counters update"
		} else {
			result["counters"] = stats.Dashboard
			result["m2"] = stats.M2
		}
		if health, err := a.Runtime.RuntimeHealth(ctx); err == nil {
			result["runtime_health"] = health
		} else {
			issues["health"] = "engine health unavailable"
		}
	}
	result["errors"] = issues
	writeJSON(w, 200, map[string]any{"success": true, "data": result})
}
