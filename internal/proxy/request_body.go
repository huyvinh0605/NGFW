package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
)

// BufferedRequestBody keeps at most max+1 bytes in memory. The extra byte
// distinguishes exactly-at-limit from oversize without draining an unbounded
// request before the engine decides what to do. No upstream object exists here.
type BufferedRequestBody struct {
	mu       sync.Mutex
	buffered []byte
	source   io.ReadCloser
	max      int
	oversize bool
	used     bool
	closed   bool
}

func ReadGateRequestBody(ctx context.Context, source io.ReadCloser, max int) (*BufferedRequestBody, error) {
	return readGateRequestBody(ctx, source, max, nil)
}

func readGateRequestBody(ctx context.Context, source io.ReadCloser, max int, lease *heldByteLease) (*BufferedRequestBody, error) {
	if ctx == nil || max < 1 || max > 1<<20 {
		return nil, inspection.ErrGateHTTPMalformed
	}
	if source == nil {
		source = http.NoBody
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = source.Close() })
	defer stop()
	buffered, err := readReservedBody(source, max+1, lease)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &BufferedRequestBody{buffered: buffered, source: source, max: max, oversize: len(buffered) > max}, nil
}

func (body *BufferedRequestBody) InspectionPrefix() ([]byte, bool) {
	if body == nil {
		return nil, false
	}
	body.mu.Lock()
	defer body.mu.Unlock()
	limit := min(len(body.buffered), body.max)
	prefix := make([]byte, limit)
	copy(prefix, body.buffered[:limit])
	return prefix, body.oversize
}

func (body *BufferedRequestBody) Close() error {
	if body == nil {
		return nil
	}
	body.mu.Lock()
	if body.closed || body.used {
		body.mu.Unlock()
		return nil
	}
	body.closed = true
	source := body.source
	body.mu.Unlock()
	return source.Close()
}

type gateBodyReplay struct {
	io.Reader
	source io.Closer
}

func (replay gateBodyReplay) Close() error { return replay.source.Close() }

// ReplayAfterAllow is the only way to transfer the original body to an
// upstream request. A BLOCK/UNAVAILABLE or wrong-request decision cannot
// acquire the reader. The original raw bytes are replayed before the unread
// tail; detector normalization never rewrites the application payload.
func (body *BufferedRequestBody) ReplayAfterAllow(decision domain.RequestDecision, expectedRequestID string) (io.ReadCloser, error) {
	if body == nil || decision.Verdict != domain.RequestAllow || decision.DecisionID == "" || decision.RequestID == "" || decision.RequestID != expectedRequestID || !decision.Coverage.Valid() {
		return nil, ErrGateDecisionInvalid
	}
	body.mu.Lock()
	defer body.mu.Unlock()
	if body.used || body.closed {
		return nil, ErrGateDecisionInvalid
	}
	body.used = true
	return gateBodyReplay{Reader: io.MultiReader(bytes.NewReader(body.buffered), body.source), source: body.source}, nil
}

func (allocator *RequestIdentityAllocator) NormalizeBufferedRequest(request *http.Request, body *BufferedRequestBody, sessionID string, secure bool, limits domain.RequestGateConfig) (domain.RequestContext, inspection.GateHTTPRequest, error) {
	if body == nil {
		return domain.RequestContext{}, inspection.GateHTTPRequest{}, errors.New("missing bounded request body")
	}
	prefix, oversize := body.InspectionPrefix()
	context, normalized, err := allocator.NormalizeRequest(request, prefix, sessionID, secure, limits)
	if err != nil {
		return domain.RequestContext{}, inspection.GateHTTPRequest{}, err
	}
	context.Truncated = oversize
	return context, normalized, nil
}

// readReservedBody reserves both old and new backing arrays while growing.
// At most max+1 raw bytes are read, preserving partial replay of the tail.
func readReservedBody(source io.Reader, maximum int, lease *heldByteLease) ([]byte, error) {
	var data []byte
	noProgress := 0
	for len(data) < maximum {
		if len(data) == cap(data) {
			capacity := min(max(cap(data)*2, 512), maximum)
			if lease != nil && !lease.reserve(capacity) {
				return nil, ErrHeldBytesFull
			}
			next := make([]byte, len(data), capacity)
			copy(next, data)
			if lease != nil {
				lease.release(cap(data))
			}
			data = next
		}
		read, err := source.Read(data[len(data):cap(data)])
		data = data[:len(data)+read]
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
		if read == 0 {
			noProgress++
			if noProgress >= 100 {
				return nil, io.ErrNoProgress
			}
		} else {
			noProgress = 0
		}
	}
	return data, nil
}

var ErrHeldBytesFull = errors.New("GATE_HELD_BYTES_FULL")
