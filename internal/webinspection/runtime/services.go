package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/gate"
	"github.com/kltngfw/ngfw/internal/webinspection/icap"
)

// RequestServices owns the broker and ICAP serve loops for one registered Squid
// peer. Native pools and the aggregate body budget are shared across peers and
// stay owned by the supervisor. Closing a listener never releases their quota.
type RequestServices struct {
	mu                           sync.Mutex
	broker                       *bridge.Broker
	native                       *NativePools
	budget                       *body.Budget
	bridgeListener, icapListener *serviceListener
	cancel                       context.CancelFunc
	lifetime                     context.Context
	done                         chan struct{}
	serving                      [2]bool
	active, quiescing            bool
	failure                      error
}

type RequestServicesConfig struct {
	Runtime                                 bridge.RuntimeBinding
	Gate                                    *gate.Client
	Native                                  *NativePools
	Budget                                  *body.Budget
	Connections, Requests, Workers, Pending int
	NativeTimeout, RequestTimeout           time.Duration
	Tag                                     string
	Limits                                  icap.Limits
	// The local socket owner supplies already-bound, exclusive listeners and
	// retains path/inode cleanup. Ownership of Close transfers only after
	// validation. Unix unlink-on-close is disabled to protect replacement paths.
	Bridge          *net.UnixListener
	ICAP            *net.TCPListener
	AuthorizeBridge bridge.Authorizer
	AuthorizeICAP   func(context.Context, net.Conn) error
}

type RequestServicesStatus struct {
	BridgeReady, ICAPReady, Active, Quiescing, Failed bool
	Usage                                             body.Usage
}

// serviceListener signals only after Server validation and worker startup reach
// Accept. Binding a port alone is insufficient proof that a handler is serving.
type serviceListener struct {
	net.Listener
	ready chan struct{}
	once  sync.Once
}

// OPTIONS is a capability probe and must work while Squid prepares. Only
// REQMOD consumes request data or creates evidence; it remains activation-gated.
type serviceREQMOD struct {
	service *RequestServices
	handler *icap.Handler
}

func (h serviceREQMOD) HandleREQMOD(ctx context.Context, e icap.Envelope, r *bufio.Reader, w net.Conn) error {
	if !h.service.admitting() {
		return ErrResource
	}
	return h.handler.HandleREQMOD(ctx, e, r, w)
}

func (l *serviceListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

// PrepareRequestServices starts mandatory adaptation but keeps new connection,
// begin and release operations closed until local Activate. prepareCtx bounds
// startup; lifetime belongs to the supervisor and must outlive preparation.
// After ownership transfer a non-nil handle is returned even on failure, so
// callers can reconcile failed cleanup. This function does not start Squid.
func PrepareRequestServices(prepareCtx, lifetime context.Context, c RequestServicesConfig) (*RequestServices, error) {
	if prepareCtx == nil || lifetime == nil || prepareCtx.Err() != nil || lifetime.Err() != nil || c.Runtime.Validate() != nil || c.Gate == nil || c.Native == nil || c.Budget == nil || c.Bridge == nil || c.ICAP == nil || c.AuthorizeBridge == nil || c.AuthorizeICAP == nil || c.Workers < 1 || c.Workers > 128 || c.Pending < 0 || c.Pending > 128 || c.NativeTimeout < time.Millisecond || c.NativeTimeout > 10*time.Second || c.RequestTimeout <= 0 || c.RequestTimeout > 30*time.Second || !c.Native.Snapshot().Ready {
		return nil, ErrResource
	}
	addr, ok := c.ICAP.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port < 1 || c.Limits.ServiceURI != fmt.Sprintf("icap://127.0.0.1:%d/sentinel/reqmod/v1", addr.Port) {
		return nil, ErrResource
	}
	for _, listener := range []interface {
		SyscallConn() (syscall.RawConn, error)
	}{c.Bridge, c.ICAP} {
		fd, err := listener.SyscallConn()
		if err != nil || fd.Control(func(uintptr) {}) != nil {
			return nil, ErrResource
		}
	}
	b, err := bridge.NewBroker(c.Runtime, c.Budget, c.Gate, c.Connections, c.Requests)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(lifetime)
	s := &RequestServices{broker: b, native: c.Native, budget: c.Budget, cancel: cancel, lifetime: ctx, done: make(chan struct{}), serving: [2]bool{true, true}}
	c.Bridge.SetUnlinkOnClose(false)
	s.bridgeListener = &serviceListener{Listener: c.Bridge, ready: make(chan struct{})}
	s.icapListener = &serviceListener{Listener: c.ICAP, ready: make(chan struct{})}
	bs := &bridge.Server{Handler: s, Workers: c.Workers, Pending: c.Pending, Authorize: func(conn *net.UnixConn) (bridge.RuntimeBinding, error) {
		r, err := c.AuthorizeBridge(conn)
		if err != nil || r != c.Runtime {
			return bridge.RuntimeBinding{}, ErrResource
		}
		return r, nil
	}}
	h := &icap.Handler{Limits: c.Limits, Tag: c.Tag, Broker: b, Inspector: &icap.PoolInspector{Pool: c.Native, Timeout: c.NativeTimeout}, Gate: c.Gate}
	is := &icap.Server{Limits: c.Limits, Tag: c.Tag, Workers: c.Workers, Pending: c.Pending, Timeout: c.RequestTimeout, Handler: serviceREQMOD{s, h}, Authorize: c.AuthorizeICAP}
	var wg sync.WaitGroup
	wg.Add(2)
	run := func(index int, serve func(context.Context, net.Listener) error, listener net.Listener) {
		defer wg.Done()
		err := serve(ctx, listener)
		s.mu.Lock()
		s.serving[index] = false
		if ctx.Err() == nil {
			s.failure = errors.Join(ErrResource, err)
		}
		s.active = false
		s.quiescing = true
		s.mu.Unlock()
		b.Quiesce()
		cancel()
		// Serve may fail validation before installing its cancellation hook.
		_ = s.bridgeListener.Close()
		_ = s.icapListener.Close()
	}
	go run(0, bs.Serve, s.bridgeListener)
	go run(1, is.Serve, s.icapListener)
	go func() { wg.Wait(); close(s.done) }()
	for _, ready := range []<-chan struct{}{s.bridgeListener.ready, s.icapListener.ready} {
		select {
		case <-ready:
		case <-s.done:
			err = ErrResource
		case <-prepareCtx.Done():
			err = prepareCtx.Err()
		}
		if err != nil {
			break
		}
	}
	status := s.Snapshot()
	if err == nil && (!status.BridgeReady || !status.ICAPReady || prepareCtx.Err() != nil) {
		err = ErrResource
	}
	if err != nil {
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		return s, errors.Join(err, s.Close(cleanup))
	}
	return s, nil
}

func (s *RequestServices) admitting() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	ok := s.active && !s.quiescing && s.failure == nil && s.serving[0] && s.serving[1] && s.lifetime.Err() == nil
	s.mu.Unlock()
	return ok && s.native.Snapshot().Ready
}
func (s *RequestServices) Snapshot() RequestServicesStatus {
	if s == nil {
		return RequestServicesStatus{Failed: true}
	}
	s.mu.Lock()
	ready := !s.quiescing && s.failure == nil && s.lifetime.Err() == nil
	out := RequestServicesStatus{BridgeReady: ready && s.serving[0], ICAPReady: ready && s.serving[1], Active: s.active && ready, Quiescing: s.quiescing, Failed: s.failure != nil}
	s.mu.Unlock()
	for index, ch := range []<-chan struct{}{s.bridgeListener.ready, s.icapListener.ready} {
		select {
		case <-ch:
		default:
			if index == 0 {
				out.BridgeReady = false
			} else {
				out.ICAPReady = false
			}
		}
	}
	if !s.native.Snapshot().Ready {
		out.BridgeReady = false
		out.ICAPReady = false
		out.Active = false
	}
	out.Usage = s.budget.Snapshot()
	return out
}
func (s *RequestServices) Activate(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return ErrResource
	}
	status := s.Snapshot()
	if !status.BridgeReady || !status.ICAPReady {
		return ErrResource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quiescing || s.failure != nil || s.lifetime.Err() != nil || !s.serving[0] || !s.serving[1] {
		return ErrResource
	}
	s.active = true
	return nil
}
func (s *RequestServices) Quiesce(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrResource
	}
	s.mu.Lock()
	s.active = false
	s.quiescing = true
	s.mu.Unlock()
	s.broker.Quiesce()
	// Keep bridge service alive for cleanup and forward evidence while draining.
	// The caller must separately obtain Squid's no-writer drain acknowledgment.
	return ctx.Err()
}
func (s *RequestServices) Close(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrResource
	}
	_ = s.Quiesce(ctx)
	s.cancel()
	_ = s.bridgeListener.Close()
	_ = s.icapListener.Close()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return errors.Join(ErrResourceBusy, ctx.Err())
	}
}
func (s *RequestServices) HandleBridge(ctx context.Context, op bridge.Operation, in any) (bridge.Result, error) {
	switch op {
	case bridge.ForwardResult, bridge.ReleaseLease, bridge.CloseConnection:
		// Receipt/cleanup does not mint a new permission.
	default:
		if !s.admitting() {
			return bridge.Result{}, ErrResource
		}
	}
	return s.broker.HandleBridge(ctx, op, in)
}
