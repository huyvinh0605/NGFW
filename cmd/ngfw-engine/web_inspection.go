package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/engine"
	webgate "github.com/kltngfw/ngfw/internal/webinspection/gate"
)

// Local opt-in controls only the v2 transport. It cannot activate a backend,
// publish a kernel receipt or make a legacy heartbeat satisfy web readiness.
// The activation owner must separately stage the exact daemon process.
func startWebGateTransport(ctx context.Context, s *engine.GateService, path, legacyPath string) (<-chan error, error) {
	if path == "" {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || s == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == filepath.Clean(legacyPath) {
		return nil, domain.ErrWebUnavailable
	}
	if err := s.InstallWebControl(); err != nil {
		return nil, err
	}
	server := &webgate.Server{Handler: s, Control: s, Authorize: s.AuthorizeWebRelay, Workers: 16, Pending: 32}
	done := make(chan error, 1)
	go func() {
		serveCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			ticks := time.NewTicker(time.Second)
			defer ticks.Stop()
			for {
				select {
				case <-serveCtx.Done():
					return
				case now := <-ticks.C:
					s.WebReleases.Expire(now, 256)
				}
			}
		}()
		done <- server.ServeUnix(serveCtx, path)
	}()
	return done, nil
}
