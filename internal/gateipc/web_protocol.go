package gateipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

const WebProtocolVersion uint16 = 2

// WebUint64 changes only the v2 boundary. V1 keeps its existing numeric fields.
type WebUint64 uint64

func (v WebUint64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(v), 10) + `"`), nil
}

func (v *WebUint64) UnmarshalJSON(raw []byte) error {
	if v == nil || len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return protocolError(CodeMalformed)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return protocolError(CodeMalformed)
	}
	if len(s) > 1 && s[0] == '0' {
		return protocolError(CodeMalformed)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return protocolError(CodeMalformed)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return protocolError(CodeMalformed)
	}
	*v = WebUint64(n)
	return nil
}

// DecodeWebObject is opt-in strict decoding for metadata-only v2 protocols.
// Required fields are exact-case names; null is never a substitute for an
// object. Operation-specific nullable fields are checked by their DTO validator.
func DecodeWebObject(raw []byte, out any, fields ...string) error {
	return DecodeWebObjectBounded(raw, DefaultMaxFrameBytes, out, fields...)
}

// DecodeWebObjectBounded is for the private native-worker metadata header.
// Gate/bridge callers retain the 256 KiB default; no attachment goes through
// this JSON decoder. Its caller validates the effective cap before reading.
func DecodeWebObjectBounded(raw []byte, maximum int, out any, fields ...string) error {
	if maximum < 1 || maximum > HardMaxFrameBytes || len(raw) == 0 || len(raw) > maximum || !utf8.Valid(raw) {
		return protocolError(CodeMalformed)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var unique func(int) error
	unique = func(depth int) error {
		if depth > 32 {
			return protocolError(CodeMalformed)
		}
		token, err := d.Token()
		if err != nil {
			return protocolError(CodeMalformed)
		}
		delim, composite := token.(json.Delim)
		if !composite {
			return nil
		}
		if delim != '{' && delim != '[' {
			return protocolError(CodeMalformed)
		}
		seen := make(map[string]bool)
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				if err != nil {
					return protocolError(CodeMalformed)
				}
				name, ok := key.(string)
				folded := strings.ToLower(name)
				if !ok || seen[folded] {
					return protocolError(CodeMalformed)
				}
				seen[folded] = true
			}
			if err := unique(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := unique(0); err != nil {
		return protocolError(CodeMalformed)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return protocolError(CodeMalformed)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil || len(object) != len(fields) {
		return protocolError(CodeMalformed)
	}
	for _, field := range fields {
		if _, exists := object[field]; !exists {
			return protocolError(CodeMalformed)
		}
	}
	// encoding/json accepts null into a scalar without changing its zero value.
	// Nullable wire values must be explicit pointers, not accidental defaults.
	target := reflect.TypeOf(out)
	if target == nil || target.Kind() != reflect.Pointer || target.Elem().Kind() != reflect.Struct {
		return protocolError(CodeMalformed)
	}
	for i := 0; i < target.Elem().NumField(); i++ {
		field := target.Elem().Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if bytes.Equal(bytes.TrimSpace(object[name]), []byte("null")) && field.Type.Kind() != reflect.Pointer {
			return protocolError(CodeMalformed)
		}
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return protocolError(CodeMalformed)
	}
	return nil
}

// ReadWebFrame reuses the v1 bounded length reader but preserves raw JSON for
// v2 duplicate/operation validation. It does not change the v1 server registry.
func ReadWebFrame(reader io.Reader) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := readFrame(reader, DefaultMaxFrameBytes, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func WriteWebFrame(writer io.Writer, value any) error {
	return writeFrame(writer, DefaultMaxFrameBytes, value)
}
