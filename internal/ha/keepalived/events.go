package keepalived

import "context"

const maxBatchEvents = 128
const eventReadBytes = 4096

// Notifications are wake-up hints. They carry no generation, process identity
// or reliable event time and must never directly change an observed VRRP role.
type EventBatch struct {
	Events   []VRRPTransition
	Invalid  uint64
	Overflow bool
}
type EventStream interface {
	Read(context.Context) (EventBatch, error) // bounded wait, work and allocation
	Close() error
}
type EventSource interface {
	Open(context.Context) (EventStream, error)
}

// A fixed-size partial line survives reads. After overflow discard through LF;
// interpreting a valid-looking suffix as another notification would be unsafe.
type eventFramer struct {
	line    [maxEventBytes]byte
	used    int
	discard bool
}

func (f *eventFramer) feed(raw []byte) EventBatch {
	out := EventBatch{}
	if len(raw) > eventReadBytes {
		f.used, f.discard = 0, true
		return EventBatch{Overflow: true}
	}
	for _, c := range raw {
		if f.discard {
			if c == '\n' {
				f.discard = false
				out.Invalid++
			}
			continue
		}
		if f.used == len(f.line) {
			f.used = 0
			if c == '\n' {
				out.Invalid++
			} else {
				f.discard = true
			}
			out.Overflow = true
			continue
		}
		f.line[f.used] = c
		f.used++
		if c != '\n' {
			continue
		}
		event, e := DecodeEvent(f.line[:f.used])
		f.used = 0
		if e != nil {
			out.Invalid++
			continue
		}
		if len(out.Events) >= maxBatchEvents {
			out.Overflow = true
			continue
		}
		out.Events = append(out.Events, event)
	}
	return out
}
