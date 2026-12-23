package gateipc

import (
	"bytes"
	"encoding/json"
	"io"
)

// DecodeWebArray bounds element count before allocating each typed value.
// Element-specific strict object decoders still enforce each field contract.
func DecodeWebArray[T any](raw []byte, maximum int) ([]T, error) {
	if maximum < 1 || maximum > 4096 || len(raw) > HardMaxFrameBytes {
		return nil, protocolError(CodeMalformed)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('[') {
		return nil, protocolError(CodeMalformed)
	}
	values := make([]T, 0, min(maximum, 16))
	for d.More() {
		if len(values) >= maximum {
			return nil, protocolError(CodeMalformed)
		}
		var value T
		if err = d.Decode(&value); err != nil {
			return nil, protocolError(CodeMalformed)
		}
		values = append(values, value)
	}
	if token, err = d.Token(); err != nil || token != json.Delim(']') {
		return nil, protocolError(CodeMalformed)
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, protocolError(CodeMalformed)
	}
	return values, nil
}
