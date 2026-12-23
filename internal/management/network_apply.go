package management

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

func (a *API) applyNetwork(w http.ResponseWriter, r *http.Request) {
	running, version := a.Config.RunningSnapshot()
	if r.Method == http.MethodGet {
		a.mu.RLock()
		probes := a.routeProbes
		a.mu.RUnlock()
		writeJSON(w, 200, map[string]any{"success": true, "interfaces": running.Interfaces, "route_probes": probes, "routes": running.Routes, "zones": running.Zones, "revision": strconv.FormatUint(version.Version, 10)})
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "METHOD_NOT_ALLOWED", "GET or POST required")
		return
	}
	var request struct {
		Routes              *[]domain.Route          `json:"routes"`
		DetachAdmissionZone string                   `json:"detach_admission_zone,omitempty"`
		Revision            string                   `json:"revision"`
		Interfaces          *[]domain.Interface      `json:"interfaces"`
		Policies            *[]domain.SecurityPolicy `json:"policies"`
		Zones               *[]domain.Zone           `json:"zones"`
	}
	if err := decode(r, &request); err != nil {
		writeError(w, 400, "INVALID_CONFIG", "Provide exactly one collection")
		return
	}
	collections := 0
	for _, present := range []bool{request.Routes != nil, request.Policies != nil, request.Interfaces != nil, request.Zones != nil} {
		if present {
			collections++
		}
	}
	if collections != 1 {
		writeError(w, 400, "INVALID_CONFIG", "Provide exactly one collection")
		return
	}
	if request.Revision != strconv.FormatUint(version.Version, 10) {
		writeError(w, 409, "CONFIG_CONFLICT", "Running configuration changed. Reload and retry.")
		return
	}
	if a.Runtime == nil {
		writeError(w, 503, "ENGINE_UNAVAILABLE", "Runtime configuration service unavailable")
		return
	}
	if request.Interfaces != nil {
		if zone, affected, last := removedAdmissionZone(running, *request.Interfaces); zone != "" {
			if request.DetachAdmissionZone != zone || running.Protection.Admission.Mode == "ENFORCE" {
				message := "Zone " + zone + " is used by Admission: " + strings.Join(affected, ", ") + "."
				if running.Protection.Admission.Mode == "ENFORCE" {
					writeError(w, 409, "ADMISSION_IN_USE", message+" Reassign the Admission rules first.")
					return
				}
				if last {
					message += " Removing the last rule will turn Admission off."
				}
				writeJSON(w, 409, map[string]any{"success": false, "error": map[string]string{"message": message, "detach_zone": zone}})
				return
			}
			detachAdmissionZone(running.Protection.Admission, zone)
		}
		running.Interfaces = *request.Interfaces
	} else if request.Routes != nil {
		running.Routes = append([]domain.Route(nil), (*request.Routes)...)
	} else if request.Policies != nil {
		// Match the config manager snapshot representation before generation preflight.
		running.Policies = append([]domain.SecurityPolicy(nil), (*request.Policies)...)
	} else {
		running.Zones = *request.Zones
	}
	if errs := a.validateCandidateConfig(r.Context(), running); len(errs) > 0 {
		writeError(w, 400, "INVALID_CONFIG", strings.Join(errs, "; "))
		return
	}
	if err := a.prepareConfigMutation(w, r, running.NetworkServices); err != nil {
		writeConfigNegotiationError(w, err)
		return
	}
	operationID := "network-apply-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	applied, err := a.Runtime.CommitConfig(r.Context(), running, version.Version, "api", "Apply configuration change", operationID)
	if err != nil {
		a.auditAction(r, "COMMIT", "config", operationID, "FAILED", err.Error())
		writeError(w, 409, "APPLY_FAILED", err.Error())
		return
	}
	a.auditAction(r, "COMMIT", "config", operationID, "SUCCESS", "Apply configuration change")
	if err := a.Config.SyncRunning(running, applied); err != nil {
		writeError(w, 503, "EDITOR_SYNC_FAILED", "Applied to Engine, but could not persist editor state. Reload before retrying.")
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": applied})
}

// Only a single deletion can propose detaching the last NIC's monitoring scope.
func removedAdmissionZone(c domain.Config, next []domain.Interface) (string, []string, bool) {
	if c.Protection == nil || c.Protection.Admission == nil || len(next)+1 != len(c.Interfaces) {
		return "", nil, false
	}
	present := map[string]bool{}
	zones := map[string]bool{}
	for _, i := range next {
		present[i.ID] = true
		zones[i.ZoneID] = true
	}
	zone := ""
	for _, i := range c.Interfaces {
		if !present[i.ID] {
			zone = i.ZoneID
		}
	}
	if zone == "" || zones[zone] {
		return "", nil, false
	}
	var affected []string
	remaining := false
	for _, rule := range c.Protection.Admission.Rules {
		for _, id := range rule.Scope.ZoneIDs {
			if id == zone {
				affected = append(affected, rule.ID)
			} else {
				remaining = true
			}
		}
	}
	if len(affected) == 0 {
		return "", nil, false
	}
	return zone, affected, !remaining
}

func detachAdmissionZone(a *domain.AdmissionConfig, zone string) {
	var keep []domain.AdmissionRule
	for _, rule := range a.Rules {
		var ids []string
		for _, id := range rule.Scope.ZoneIDs {
			if id != zone {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			rule.Scope.ZoneIDs = ids
			keep = append(keep, rule)
		}
	}
	a.Rules = keep
	if len(keep) == 0 {
		a.Mode = "OFF"
	}
}
