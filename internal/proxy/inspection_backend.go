package proxy

import (
	"context"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/internalchannel"
	"github.com/kltngfw/ngfw/internal/inspection/requestwire"
)

// InspectionBackendConfig is pinned when a runtime is prepared. Shadow results
// never enter the request authorizer. Inspectors must honor cancellation.
type InspectionBackendConfig struct {
	Mode                  internalchannel.Backend
	Primary, Shared       RequestInspector
	MaxInFlight, MaxBytes int
	Timeout               time.Duration
}

type InspectionBackendStats struct {
	Admitted, Rejected, Complete, Unavailable uint64
	Active, HeldBytes                         int
}

// InspectionBackend bounds detached shadow copies independently of the gate's
// replay buffers. Quota remains charged until the shared inspector returns,
// even if the authoritative request has already finished.
type InspectionBackend struct {
	config InspectionBackendConfig
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	stats  InspectionBackendStats
	wg     sync.WaitGroup
}

func NewInspectionBackend(ctx context.Context, c InspectionBackendConfig) (*InspectionBackend, error) {
	if ctx == nil || ctx.Err() != nil || c.Primary == nil {
		return nil, internalchannel.ErrUnavailable
	}
	if c.Mode == "" {
		c.Mode = internalchannel.BackendPCAP
	}
	switch c.Mode {
	case internalchannel.BackendPCAP:
	case internalchannel.BackendShadow:
		if c.Shared == nil || c.MaxInFlight < 1 || c.MaxInFlight > 1024 || c.MaxBytes < 1 || c.MaxBytes > 64<<20 || c.Timeout <= 0 || c.Timeout > 30*time.Second {
			return nil, internalchannel.ErrUnavailable
		}
	case internalchannel.BackendEnforce:
		return nil, internalchannel.ErrCapabilityMissing
	default:
		return nil, internalchannel.ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	return &InspectionBackend{config: c, ctx: ctx, cancel: cancel}, nil
}

func (b *InspectionBackend) InspectRequest(ctx context.Context, id string, request inspection.GateHTTPRequest) (domain.RequestInspectionResult, error) {
	if ctx == nil {
		return domain.RequestInspectionResult{}, internalchannel.ErrUnavailable
	}
	b.mu.Lock()
	closed := b.closed || b.ctx.Err() != nil
	b.mu.Unlock()
	if closed {
		return domain.RequestInspectionResult{}, internalchannel.ErrUnavailable
	}
	if b.config.Mode == internalchannel.BackendShadow {
		b.submit(ctx, id, request)
	}
	// Exactly one authoritative call; shared errors never trigger retry/fallback.
	return b.config.Primary.InspectRequest(ctx, id, request)
}

func (b *InspectionBackend) submit(ctx context.Context, id string, request inspection.GateHTTPRequest) {
	_, err := requestwire.Measure(request)
	// Account for retained strings and header slices, including headers omitted
	// by the serializer. Validation happens before cloning any body/header data.
	size := len(request.Body) + len(request.Method) + len(request.Scheme) + len(request.Host) + len(request.Path) + len(request.RawQuery) + len(request.HTTPVersion) + len(request.ContentType) + len(request.ContentEncoding) + 4096
	for key, values := range request.Headers {
		size += len(key) + 128 + len(values)*32
		for _, value := range values {
			size += len(value)
		}
	}
	b.mu.Lock()
	if err != nil || ctx.Err() != nil || b.closed || b.ctx.Err() != nil || b.stats.Active >= b.config.MaxInFlight || size > b.config.MaxBytes-b.stats.HeldBytes {
		b.stats.Rejected++
		b.mu.Unlock()
		return
	}
	b.stats.Active++
	b.stats.HeldBytes += size
	b.stats.Admitted++
	b.wg.Add(1)
	b.mu.Unlock()
	copy := request.Clone()
	shadowCtx, cancel := context.WithTimeout(ctx, b.config.Timeout)
	stop := context.AfterFunc(b.ctx, cancel)
	go func() {
		defer b.wg.Done()
		defer cancel()
		defer stop()
		result, err := b.config.Shared.InspectRequest(shadowCtx, id, copy)
		b.mu.Lock()
		defer b.mu.Unlock()
		b.stats.Active--
		b.stats.HeldBytes -= size
		if err == nil && result.RequestID == id && result.Completed && result.Coverage == domain.CoverageComplete {
			b.stats.Complete++
		} else {
			b.stats.Unavailable++
		}
	}()
}

func (b *InspectionBackend) Stats() InspectionBackendStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stats
}

func (b *InspectionBackend) Close() {
	b.mu.Lock()
	b.closed = true
	b.cancel()
	b.mu.Unlock()
	b.wg.Wait()
}
