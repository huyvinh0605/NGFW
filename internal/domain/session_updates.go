package domain

import (
	"context"
	"errors"
	"time"
)

var ErrSessionWatchCapacity = errors.New("session watch capacity reached")

// SessionDelta belongs to the enclosing session bucket. It deliberately has
// no tuple, session ID, event ID, payload, or copy of unchanged session fields.
// Counter values are decimal strings to preserve uint64 precision over JSON.
type SessionDelta struct {
	Sequence   uint64            `json:"sequence"`
	ObservedAt time.Time         `json:"observed_at"`
	Changes    map[string]string `json:"changes"`
}

type SessionUpdatePage struct {
	SessionID        string         `json:"session_id"`
	StreamID         string         `json:"stream_id"`
	SnapshotTime     time.Time      `json:"snapshot_time"`
	Session          RuntimeSession `json:"session"`
	Items            []SessionDelta `json:"items"`
	NextSequence     uint64         `json:"next_sequence"`
	Gap              bool           `json:"gap"`
	ExpiredCount     uint64         `json:"expired_count"`
	EvictedCount     uint64         `json:"evicted_count"`
	RetentionSeconds int            `json:"retention_seconds"`
}

// Optional additive API: existing runtime clients need not implement watches.
type SessionUpdateReader interface {
	ReadSessionUpdates(context.Context, string, uint64) (SessionUpdatePage, error)
}
