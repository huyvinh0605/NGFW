package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

const protectionSchemaHeader = "X-NGFW-Protection-Schema"
const candidateDigestHeader = "X-NGFW-Candidate-Digest"
const protectionDigestHeader = "X-NGFW-Protection-Digest"

func markDeletedProfiles(base, next domain.Config, intent *config.ProtectionWriteIntent) {
	markDeletedWebProfiles(base, next, &intent.Web)
	if intent.SchemaVersion != 1 {
		return
	}
	ids := map[string]bool{}
	for _, p := range next.Profiles {
		ids[p.ID] = true
	}
	for _, p := range base.Profiles {
		if !ids[p.ID] {
			intent.ProfilePresence[p.ID] = "DELETE"
		}
	}
}

func setProtectionHeaders(w http.ResponseWriter, c domain.Config, digest string) {
	setWebHeaders(w, c)
	w.Header().Set(protectionSchemaHeader, "1")
	w.Header().Set(candidateDigestHeader, digest)
	w.Header().Set(protectionDigestHeader, config.ProtectionDigest(c))
}

func protectionIntent(r *http.Request) (config.ProtectionWriteIntent, error) {
	out := config.ProtectionWriteIntent{ExpectedCandidateDigest: r.Header.Get(candidateDigestHeader), ExpectedProtectionDigest: r.Header.Get(protectionDigestHeader), ProfilePresence: map[string]string{}}
	web, err := webWriteIntent(r)
	if err != nil {
		return out, err
	}
	out.Web = web
	for _, header := range []string{protectionSchemaHeader, candidateDigestHeader, protectionDigestHeader} {
		if len(r.Header.Values(header)) > 1 {
			return out, config.ErrProtectionConflict
		}
	}
	if raw := r.Header.Get(protectionSchemaHeader); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || v != 1 || raw != "1" {
			return out, config.ErrProtectionConflict
		}
		out.SchemaVersion = uint16(v)
	}
	return out, nil
}

// Inspect raw field presence before decoding. A missing extension is a legacy
// write, while explicit null is a negotiated clear. Decode also rejects unknown
// fields, duplicate keys, trailing values and an oversized body.
func decodeProtectionWrite(r *http.Request, value any) (config.ProtectionWriteIntent, error) {
	intent, err := protectionIntent(r)
	if err != nil {
		return intent, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
	if err != nil {
		return intent, err
	}
	if len(body) > 2<<20 {
		return intent, errors.New("configuration body exceeds limit")
	}
	if bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		if _, collection := value.(*[]domain.SecurityProfile); !collection {
			return intent, errors.New("configuration object must not be null")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := checkUniqueJSON(dec, 0); err != nil {
		return intent, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return intent, errors.New("one JSON value required")
	}
	dec = json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return intent, err
	}
	var profiles []json.RawMessage
	switch value.(type) {
	case *domain.Config:
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return intent, err
		}
		if field, ok := raw["protection"]; ok {
			intent.ProtectionPresent = true
			intent.ClearProtection = bytes.Equal(bytes.TrimSpace(field), []byte("null"))
		}
		if rawProfiles, ok := raw["security_profiles"]; ok {
			if err := json.Unmarshal(rawProfiles, &profiles); err != nil {
				return intent, err
			}
		}
	case *[]domain.SecurityProfile:
		if err := json.Unmarshal(body, &profiles); err != nil {
			return intent, err
		}
	case *domain.SecurityProfile:
		value.(*domain.SecurityProfile).ID = strings.TrimPrefix(r.URL.Path, "/api/v1/security-profiles/")
		profiles = []json.RawMessage{body}
	default:
		return intent, errors.New("unsupported protection write target")
	}
	for _, item := range profiles {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(item, &raw); err != nil {
			return intent, err
		}
		var id string
		if p, single := value.(*domain.SecurityProfile); single {
			id = p.ID
		} else if err := json.Unmarshal(raw["id"], &id); err != nil {
			return intent, errors.New("profile requires stable id")
		}
		if _, exists := intent.ProfilePresence[id]; exists {
			return intent, errors.New("duplicate profile id")
		}
		intent.ProfilePresence[id] = "ABSENT"
		if field, exists := raw["flow_ml"]; exists {
			intent.ProfilePresence[id] = "SET"
			if bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
				intent.ProfilePresence[id] = "CLEAR"
			}
		}
	}
	if err := decodeWebPresence(body, value, &intent.Web); err != nil {
		return intent, err
	}
	return intent, nil
}

func checkUniqueJSON(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting limit exceeded")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate or invalid JSON key")
			}
			seen[name] = true
			if err := checkUniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := checkUniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	_, err = d.Token()
	return err
}

// All draft writers use this CAS, including legacy endpoints unrelated to
// protection. They cannot overwrite an extension changed during validation.
func (a *API) saveCandidate(w http.ResponseWriter, r *http.Request, base, next domain.Config, digest string, intent config.ProtectionWriteIntent, requireValid bool) ([]string, bool) {
	merged, err := config.MergeProtectionWrite(base, next, intent)
	if err != nil {
		writeError(w, http.StatusConflict, "CONFIG_CONFLICT", err.Error())
		return nil, false
	}
	errs, err := a.Config.SetCandidateIfCurrent(merged, digest, requireValid)
	if err != nil {
		status, code := http.StatusInternalServerError, "CANDIDATE_PERSIST_FAILED"
		if errors.Is(err, config.ErrCandidateConflict) {
			status, code = http.StatusConflict, "CONFIG_CONFLICT"
		}
		writeError(w, status, code, err.Error())
		return nil, false
	}
	return errs, true
}

func (a *API) beginDraft(w http.ResponseWriter, r *http.Request) (domain.Config, domain.Config, string, config.ProtectionWriteIntent, bool) {
	c, digest := a.Config.CandidateSnapshot()
	intent, err := protectionIntent(r)
	if err != nil {
		writeError(w, http.StatusConflict, "CONFIG_CONFLICT", err.Error())
		return c, c, digest, intent, false
	}
	if r.Method == http.MethodGet {
		setProtectionHeaders(w, c, digest)
	}
	// The digest covers every field. Detach all collections before a handler
	// edits rows in place, otherwise its own edit would mutate the CAS baseline.
	base := config.CloneConfig(c)
	return c, base, digest, intent, true
}
