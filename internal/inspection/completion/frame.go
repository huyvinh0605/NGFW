// Package completion implements the bounded UIE/1 control envelope. It does not
// authenticate peers or turn stock Suricata telemetry into completion evidence.
package completion

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const MaxFrame = 256 << 10

var ErrProtocol = errors.New("UIE_PROTOCOL_INVALID")

type Message struct {
	Version     string          `json:"version"`
	Kind        string          `json:"kind"`
	MessageID   string          `json:"message_id"`
	SensorEpoch string          `json:"sensor_epoch"`
	Payload     json.RawMessage `json:"payload"`
}

func (m Message) valid() bool {
	if m.Version != "UIE/1" || len(m.MessageID) != 32 || len(m.SensorEpoch) == 0 || len(m.SensorEpoch) > 128 {
		return false
	}
	if _, err := hex.DecodeString(m.MessageID); err != nil {
		return false
	}
	switch m.Kind {
	case "HELLO", "CAPABILITIES", "REGISTER", "REGISTER_ACK", "RESULT", "RESULT_ACK", "CANCEL", "RETIRED", "HEALTH":
	default:
		return false
	}
	p := bytes.TrimSpace(m.Payload)
	return len(p) > 1 && p[0] == '{' && json.Valid(p)
}

// Read consumes exactly one frame. Callers must close the peer on any error;
// attempting resynchronization would make request attribution ambiguous.
func Read(r io.Reader) (Message, error) {
	var m Message
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return m, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxFrame {
		return m, ErrProtocol
	}
	body := make([]byte, int(n))
	if _, err := io.ReadFull(r, body); err != nil {
		return m, err
	}
	if !utf8.Valid(body) || !uniqueKeys(body) {
		return m, ErrProtocol
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Message{}, ErrProtocol
	}
	var extra any
	if dec.Decode(&extra) != io.EOF || !m.valid() {
		return Message{}, ErrProtocol
	}
	return m, nil
}

func Write(w io.Writer, m Message) error {
	if !m.valid() {
		return ErrProtocol
	}
	body, err := json.Marshal(m)
	if err != nil || len(body) > MaxFrame || !uniqueKeys(body) {
		return ErrProtocol
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, body)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Reject duplicate keys at every depth, including escaped spellings. Decoder's
// default last-value-wins behavior is unsuitable for identity-bearing messages.
func uniqueKeys(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return true
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return false
				}
				key, ok := k.(string)
				if !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		}
		return false
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
