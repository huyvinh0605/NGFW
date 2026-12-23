// Package internalchannel prototypes a real TCP inspection transport.
// Transport delivery is never an inspection completion signal.
package internalchannel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/inspection/requestwire"
)

var (
	ErrUnavailable = errors.New("GATE_SENSOR_UNAVAILABLE")
	ErrFull        = errors.New("GATE_QUEUE_FULL")
	ErrBarrier     = errors.New("GATE_EVE_INCOMPLETE")
	ErrMismatch    = errors.New("GATE_EVE_MISMATCH")
)

// Binding is private control-plane metadata; it must not be injected into
// HTTP headers or used as a CNN feature. Source is the real kernel TCP tuple.
type Binding struct {
	RequestID, AttemptID, Source, Destination, SHA256 string
	Identity                                          RequestIdentity
	Plan                                              domain.UnifiedInspectionPlan
	NetworkNamespace, Family                          string
	RemainingBudgetMS                                 uint32
	Bytes                                             int
}
type Receipt struct {
	ParserRequestDone, DetectionDone bool
	ObservedSHA256                   string
	CoverageFlags                    []string
	Binding                          Binding
	InspectedBytes                   int
	Complete                         bool
	Denied                           bool
	Alerts                           []domain.RequestAlert
}

// CompletionSource must be a trusted sensor-side implementation that observes
// parser completion AND detection completion, including gaps/limits/reload.
// EVE alerts, flow-close, quiet periods and TCP ACKs cannot implement this
// contract on their own. No stock-Suricata implementation is provided yet.
type CompletionSource interface {
	// Register must return only after the sensor acknowledges this exact binding.
	// No HTTP payload is sent before this succeeds. Implementations must honor ctx.
	Register(context.Context, Binding) (CompletionSession, error)
}

// CompletionSession owns one registration. Close retires it synchronously,
// including on send errors; it must be bounded and safe after Wait returns.
// This is a local interface, not an implementation of the sensor protocol.
type CompletionSession interface {
	Wait(context.Context) (Receipt, error)
	Close()
}
type Config struct {
	Endpoint, SourceAddress, NetworkNamespace string
	Plan                                      domain.UnifiedInspectionPlan
	Timeout                                   time.Duration
	MaxInFlight, MaxBytes                     int
	Completion                                CompletionSource
}
type Channel struct {
	config Config
	slots  chan struct{}
	mu     sync.Mutex
	held   int
}

func New(c Config) (*Channel, error) {
	endpoint, err := netip.ParseAddrPort(c.Endpoint)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || !endpoint.Addr().Is4() ||
		!c.Plan.Valid() ||
		c.MaxInFlight < 1 || c.MaxInFlight > 1024 || c.MaxBytes < 1 || c.MaxBytes > 64<<20 ||
		c.Timeout <= 0 || c.Timeout > 30*time.Second || c.NetworkNamespace == "" || len(c.NetworkNamespace) > 128 ||
		!utf8.ValidString(c.NetworkNamespace) || strings.IndexFunc(c.NetworkNamespace, unicode.IsControl) >= 0 {
		return nil, ErrUnavailable
	}
	source, err := netip.ParseAddr(c.SourceAddress)
	if err != nil || !source.Is4() || !source.IsLoopback() || source == endpoint.Addr() {
		return nil, ErrUnavailable
	}
	return &Channel{config: c, slots: make(chan struct{}, c.MaxInFlight)}, nil
}

// InspectRequest implements proxy.RequestInspector. Existing proxy code owns
// raw replay, decompression, the engine decision and upstream forwarding.
func (c *Channel) InspectRequest(ctx context.Context, id string, request inspection.GateHTTPRequest) (domain.RequestInspectionResult, error) {
	result := domain.RequestInspectionResult{RequestID: id, RulesetID: c.config.Plan.RulesetID, RulesetHash: c.config.Plan.RulesetHash, Coverage: domain.RequestCoverageUnavailable}
	if ctx == nil || len(id) != 32 {
		return result, ErrMismatch
	}
	if _, err := hex.DecodeString(id); err != nil {
		return result, ErrMismatch
	}
	identity, ok := ctx.Value(identityKey{}).(RequestIdentity)
	if !ok || identity.PolicyID != c.config.Plan.PolicyID || identity.ConfigGeneration != c.config.Plan.ConfigGeneration {
		return result, ErrMismatch
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return result, ErrFull
	}
	defer func() { <-c.slots }()
	ctx, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()
	// Use the same semantic serialization as the baseline without Build(), PCAP
	// headers, fabricated TCP sequences, files, or private Suricata processes.
	size, err := requestwire.Measure(request)
	if err != nil {
		return result, err
	}
	c.mu.Lock()
	if size.ScratchBytes > c.config.MaxBytes-c.held {
		c.mu.Unlock()
		return result, ErrFull
	}
	c.held += size.ScratchBytes
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.held -= size.ScratchBytes; c.mu.Unlock() }()
	payload, err := requestwire.Serialize(request)
	if err != nil {
		return result, err
	}
	if c.config.Completion == nil {
		return result, ErrBarrier
	}
	conn, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.config.SourceAddress)}}).DialContext(ctx, "tcp4", c.config.Endpoint)
	if err != nil {
		return result, ErrUnavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return result, ErrUnavailable
	}
	digest := sha256.Sum256(payload)
	attempt := make([]byte, 16)
	if _, err = rand.Read(attempt); err != nil {
		return result, ErrUnavailable
	}
	remainingMS := time.Until(deadline).Milliseconds()
	if remainingMS < 1 {
		return result, context.DeadlineExceeded
	}
	binding := Binding{RequestID: id, AttemptID: hex.EncodeToString(attempt), Identity: identity, Plan: c.config.Plan,
		NetworkNamespace: c.config.NetworkNamespace, Family: "IPv4", RemainingBudgetMS: uint32(remainingMS),
		Source: conn.LocalAddr().String(), Destination: conn.RemoteAddr().String(), SHA256: hex.EncodeToString(digest[:]), Bytes: len(payload)}
	session, err := c.config.Completion.Register(ctx, binding)
	if err != nil {
		if session != nil {
			session.Close()
		}
		return result, err
	}
	if session == nil {
		return result, ErrUnavailable
	}
	defer session.Close()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Delivery and sensor evidence progress independently. A dropped packet may
	// prevent the receiver from replying, but must not hide a positive DENY.
	workCtx, stopWork := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { stopWork(); conn.Close(); workers.Wait() }()
	delivered := make(chan error, 1)
	type outcome struct {
		receipt Receipt
		err     error
	}
	evidence := make(chan outcome, 1)
	workers.Add(2)
	go func() {
		defer workers.Done()
		_, err := io.Copy(conn, bytes.NewReader(payload))
		if err == nil {
			response, readErr := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), nil)
			err = readErr
			if err == nil {
				response.Body.Close()
				if response.StatusCode != http.StatusNoContent || response.ContentLength != 0 {
					err = ErrUnavailable
				}
			}
		}
		delivered <- err
	}()
	go func() { defer workers.Done(); r, e := session.Wait(workCtx); evidence <- outcome{r, e} }()
	var receipt *Receipt
	transportDone := false
	var transportErr error
	for {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case err := <-delivered:
			transportDone, transportErr = true, err
			delivered = nil
		case event := <-evidence:
			evidence = nil
			if err := ctx.Err(); err != nil {
				return result, err
			}
			r := event.receipt
			// A trusted terminal DENY may accompany a subsequent transport error.
			// Validate it first: losing known blocking evidence here could let the
			// engine apply OPEN to an unavailable result. Non-DENY errors remain
			// unavailable, and malformed DENY is never accepted.
			if event.err != nil && !r.Denied {
				return result, event.err
			}
			if r.Binding != binding || len(r.Alerts) > 128 || r.InspectedBytes < 0 || r.InspectedBytes > len(payload) {
				return result, ErrMismatch
			}
			if r.Denied {
				if r.Complete || binding.Plan.Mode != domain.InspectionModeIPS || !blockingAlert(r.Alerts) {
					return result, ErrMismatch
				}
				result.Coverage = domain.RequestCoveragePartial
				result.Alerts = append([]domain.RequestAlert(nil), r.Alerts...)
				return result, nil
			}
			if !r.Complete || !r.ParserRequestDone || !r.DetectionDone || r.ObservedSHA256 != binding.SHA256 || len(r.CoverageFlags) != 0 || r.InspectedBytes != len(payload) {
				return result, ErrMismatch
			}
			receipt = &r
		}
		if receipt != nil && transportDone {
			if transportErr != nil {
				return result, ErrUnavailable
			}
			if err := ctx.Err(); err != nil {
				return result, err
			}
			result.Completed = true
			result.Coverage = domain.CoverageComplete
			result.Alerts = append([]domain.RequestAlert(nil), receipt.Alerts...)
			return result, nil
		}
	}
}

func blockingAlert(alerts []domain.RequestAlert) bool {
	for _, a := range alerts {
		switch a.Action {
		case "blocked", "drop", "reject", "deny":
			return true
		}
	}
	return false
}
