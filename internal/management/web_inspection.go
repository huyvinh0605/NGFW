package management

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

const webSchemaHeader = "X-NGFW-Web-Schema"
const webDigestHeader = "X-NGFW-Web-Digest"

func webWriteIntent(r *http.Request) (config.WebWriteMask, error) {
	out := config.WebWriteMask{ExpectedCandidateDigest: r.Header.Get(candidateDigestHeader), ExpectedWebDigest: r.Header.Get(webDigestHeader), ProfilePresence: map[string]string{}}
	for _, h := range []string{webSchemaHeader, webDigestHeader} {
		if len(r.Header.Values(h)) > 1 {
			return out, domain.ErrWebConflict
		}
	}
	if v := r.Header.Get(webSchemaHeader); v != "" {
		if v != "1" {
			return out, domain.ErrWebConflict
		}
		out.SchemaVersion = 1
	}
	return out, nil
}

func presence(raw map[string]json.RawMessage, field string) string {
	b, ok := raw[field]
	if !ok {
		return "ABSENT"
	}
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return "CLEAR"
	}
	return "SET"
}

// Called by the shared bounded/strict JSON decoder, after duplicate/unknown
// field checks. It does not read r.Body again or create another draft writer.
func decodeWebPresence(body []byte, value any, mask *config.WebWriteMask) error {
	var profiles []json.RawMessage
	switch v := value.(type) {
	case *domain.Config:
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return err
		}
		mask.GatePresence = presence(raw, "request_gate")
		if mask.GatePresence == "SET" {
			var gate map[string]json.RawMessage
			if err := json.Unmarshal(raw["request_gate"], &gate); err != nil {
				return err
			}
			mask.BackendPresence = presence(gate, "backend")
			mask.ConfigPresence = presence(gate, "web_inspection")
		}
		if rawProfiles, ok := raw["security_profiles"]; ok {
			if err := json.Unmarshal(rawProfiles, &profiles); err != nil {
				return err
			}
		}
	case *[]domain.SecurityProfile:
		if err := json.Unmarshal(body, &profiles); err != nil {
			return err
		}
	case *domain.SecurityProfile:
		profiles = []json.RawMessage{body}
		_ = v
	default:
		return domain.ErrWebConflict
	}
	for _, rawProfile := range profiles {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rawProfile, &raw); err != nil {
			return err
		}
		var id string
		if p, ok := value.(*domain.SecurityProfile); ok {
			id = p.ID
		} else if err := json.Unmarshal(raw["id"], &id); err != nil {
			return err
		}
		if _, exists := mask.ProfilePresence[id]; exists {
			return domain.ErrWebConflict
		}
		state := "ABSENT"
		if p := presence(raw, "request_gate"); p == "CLEAR" {
			state = "CLEAR"
		} else if p == "SET" {
			var gate map[string]json.RawMessage
			if err := json.Unmarshal(raw["request_gate"], &gate); err != nil {
				return err
			}
			state = presence(gate, "web_profile_id")
			if state == "SET" {
				var value string
				if err := json.Unmarshal(gate["web_profile_id"], &value); err != nil {
					return err
				}
				if value == "" {
					state = "CLEAR"
				}
			}
		}
		mask.ProfilePresence[id] = state
	}
	return nil
}

func markDeletedWebProfiles(base, next domain.Config, mask *config.WebWriteMask) {
	if mask.SchemaVersion != 1 {
		return
	}
	ids := map[string]bool{}
	for _, p := range next.Profiles {
		ids[p.ID] = true
	}
	if mask.ProfilePresence == nil {
		mask.ProfilePresence = map[string]string{}
	}
	for _, p := range base.Profiles {
		if !ids[p.ID] {
			mask.ProfilePresence[p.ID] = "DELETE"
		}
	}
}

func setWebHeaders(w http.ResponseWriter, c domain.Config) {
	w.Header().Set(webSchemaHeader, "1")
	w.Header().Set(webDigestHeader, config.WebInspectionDigest(c))
}
