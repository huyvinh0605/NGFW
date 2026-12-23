package engineipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Applied only to the new opcode. Keep legacy decoding compatibility while
// refusing ambiguous config/epoch fields at the new negotiation boundary.
func decodeWebMutation(raw []byte, out any) error {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("web mutation requires an object")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var unique func(int) error
	unique = func(depth int) error {
		if depth > 64 {
			return errors.New("web mutation nesting exceeded")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, composite := token.(json.Delim)
		if !composite {
			return nil
		}
		if delim != '{' && delim != '[' {
			return errors.New("web mutation malformed")
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				folded := strings.ToLower(name)
				if !ok || seen[folded] {
					return errors.New("web mutation duplicate key")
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
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("web mutation trailing data")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}
