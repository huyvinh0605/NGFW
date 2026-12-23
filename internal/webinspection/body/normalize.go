package body

import (
	"context"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/inspection"
)

// InspectionView borrows the held request under its mutex. It cannot extend
// the lease lifetime or be used after Close. The raw representation is never
// replaced by this view, including when gzip decoding succeeds.
type InspectionView struct{ held *HeldRequest }

func NormalizeForWAF(ctx context.Context, h *HeldRequest) (InspectionView, error) {
	if ctx == nil || h == nil {
		return InspectionView{}, ErrBodyMalformed
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return InspectionView{}, ErrBodyClosed
	}
	if err := ctx.Err(); err != nil {
		return InspectionView{}, err
	}
	if h.normalized {
		return InspectionView{h}, nil
	}
	encoding, count := "", 0
	for _, header := range h.head.Headers {
		if strings.EqualFold(header.Name, "content-encoding") {
			encoding = strings.ToLower(strings.TrimSpace(header.Value))
			count++
		}
	}
	if count > 1 {
		return InspectionView{}, ErrBodyMalformed
	}
	decoded, err := inspection.DecodeWebBody(ctx, encoding, h.raw, h.limits.DecodedBytes, h.limits.MaxRatio)
	if err != nil {
		return InspectionView{}, err
	}
	headers, err := CanonicalHead(h.head)
	if err != nil {
		clear(decoded)
		return InspectionView{}, err
	}
	output := make([]Header, 0, len(headers)+1)
	for _, header := range headers {
		if header.Name != "content-encoding" {
			output = append(output, header)
		}
	}
	output = append(output, Header{"content-length", strconv.Itoa(len(decoded))})
	h.inspectionHead = h.head
	h.inspectionHead.Headers = output
	h.decoded, h.normalized = decoded, true
	h.transform = "identity-v1"
	if encoding == "gzip" {
		h.transform = "gzip-single-member-v1"
	}
	return InspectionView{h}, nil
}

func (v InspectionView) Visit(visit func(Head, []byte, string) error) error {
	if v.held == nil {
		return ErrBodyClosed
	}
	h := v.held
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || !h.normalized {
		return ErrBodyClosed
	}
	return visit(h.inspectionHead, h.decoded, h.transform)
}
