package body

import (
	"context"
	"errors"
	"io"
	"sync"
)

var (
	ErrBodyMalformed = errors.New("WEB_REQUEST_MALFORMED")
	ErrBodyLimit     = errors.New("WEB_BODY_LIMIT")
	ErrBodyClosed    = errors.New("WEB_BODY_CLOSED")
)

// EntitySource is the single ICAP transaction framing reader. EOF alone is not
// enough: Complete proves the final chunk/trailer framing was consumed. The
// connection owner must install a read deadline before invoking this reader;
// cancellation never starts a second, abandoned goroutine around a socket read.
type EntitySource interface {
	io.Reader
	Complete() bool
}

type HeldRequest struct {
	mu                 sync.Mutex
	head               Head
	raw, decoded       []byte
	digest             string
	lease              *BudgetLease
	owner              Owner
	limits             Limits
	closed, normalized bool
	inspectionHead     Head
	transform          string
}

// ReadHeldRequest consumes the ICAP owner's reference on success AND failure.
// The connector's independent reference remains live until its own close ACK.
// head is the result of the sole encapsulated HTTP parser, never reparsed here.
func ReadHeldRequest(ctx context.Context, src EntitySource, head Head, declared *uint64, lease *BudgetLease, owner Owner) (held *HeldRequest, err error) {
	if owner.Role != ICAPOwner {
		return nil, ErrOwner
	}
	limits, err := lease.Limits(owner)
	if err != nil {
		return nil, err
	}
	var raw []byte
	defer func() {
		if err != nil {
			clear(raw)
			_ = lease.Release(owner)
		}
	}()
	if ctx == nil || src == nil {
		return nil, ErrOwner
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if _, err = CanonicalHead(head); err != nil {
		return nil, err
	}
	if declared != nil && *declared > uint64(limits.RawBytes) {
		return nil, ErrBodyLimit
	}
	raw = make([]byte, limits.RawBytes+1)
	size, empty := 0, 0
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := src.Read(raw[size:])
		if n < 0 || n > len(raw)-size {
			return nil, ErrBodyMalformed
		}
		size += n
		if size > limits.RawBytes {
			return nil, ErrBodyLimit
		}
		if readErr == io.EOF {
			if !src.Complete() || declared != nil && uint64(size) != *declared {
				return nil, ErrBodyMalformed
			}
			break
		}
		if readErr != nil {
			return nil, ErrBodyMalformed
		}
		if n == 0 {
			empty++
			if empty >= 100 {
				return nil, io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	digest, err := RawDigest(head, raw[:size])
	if err != nil {
		return nil, err
	}
	head.Headers = append([]Header(nil), head.Headers...)
	return &HeldRequest{head: head, raw: raw[:size], digest: digest, lease: lease, owner: owner, limits: limits}, nil
}

func (h *HeldRequest) Digest() (string, uint64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return "", 0, ErrBodyClosed
	}
	return h.digest, uint64(len(h.raw)), nil
}

// VisitRaw lends immutable bytes only for the duration of the callback. The
// callback must not retain or mutate slices. Cross-process copies need their
// own lease reference before serialization (released after consume/reap).
func (h *HeldRequest) VisitRaw(visit func(Head, []byte) error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrBodyClosed
	}
	return visit(h.head, h.raw)
}

func (h *HeldRequest) Retain(owner Owner) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrBodyClosed
	}
	return h.lease.Retain(h.owner, owner)
}

func (h *HeldRequest) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	clear(h.raw[:cap(h.raw)])
	clear(h.decoded[:cap(h.decoded)])
	h.raw = nil
	h.decoded = nil
	h.head = Head{}
	h.inspectionHead = Head{}
	return h.lease.Release(h.owner)
}
