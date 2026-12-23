package domain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
)

// SessionGroupKey is a typed filter for the live monitor, never an authorization token.
type SessionGroupKey struct {
	Source, Destination netip.Addr
	Port                uint16
	Protocol            uint8
	Direction           ConnectionType
	From, To, Namespace string
	Zone                uint16
}

func (k SessionGroupKey) Token() string {
	data, _ := json.Marshal(k)
	return base64.RawURLEncoding.EncodeToString(data)
}

func ParseSessionGroup(token string) (SessionGroupKey, error) {
	var key SessionGroupKey
	if len(token) > 2048 {
		return key, errors.New("session group too long")
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(data, &key) != nil || (key.Protocol != 6 && key.Protocol != 17) || !key.Source.IsValid() || !key.Destination.IsValid() {
		return SessionGroupKey{}, errors.New("invalid session group")
	}
	return key, nil
}

type SessionCounts struct {
	Active  uint64 `json:"active_connections"`
	Allowed uint64 `json:"allowed_connections"`
}
