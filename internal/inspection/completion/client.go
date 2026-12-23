package completion

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection/internalchannel"
)

// Capabilities are negotiated against a supervisor-pinned sensor identity.
// Advertising them is a protocol requirement, not proof of detector correctness.
type Capabilities struct {
	Plan                domain.UnifiedInspectionPlan `json:"plan"`
	Namespace           string                       `json:"namespace"`
	ParserCompletion    bool                         `json:"parser_completion"`
	DetectionCompletion bool                         `json:"detection_completion"`
	StreamDigest        bool                         `json:"stream_digest"`
	GapTracking         bool                         `json:"gap_tracking"`
	FinalAlerts         bool                         `json:"final_alerts"`
}

type ClientConfig struct {
	SocketPath string
	Peer       PeerIdentity
	Registry   RegistryConfig
}

// Client implements the channel's completion transport. It requires an actual
// UIE/1 producer; stock EVE output cannot satisfy this interface. There is no
// reconnect/retry of an ambiguous registration or automatic backend fallback.
type Client struct {
	config   ClientConfig
	registry *Registry
	mu       sync.Mutex
	closed   bool
	sessions map[string]*clientSession
}

func NewClient(c ClientConfig) (*Client, error) {
	if !filepath.IsAbs(c.SocketPath) || len(c.SocketPath) > 107 || c.Peer.PID <= 0 || c.Peer.StartTicks == 0 || c.Peer.BootID == "" {
		return nil, ErrProtocol
	}
	r, err := NewRegistry(c.Registry)
	if err != nil {
		return nil, err
	}
	return &Client{config: c, registry: r, sessions: make(map[string]*clientSession)}, nil
}

func (c *Client) Register(ctx context.Context, b internalchannel.Binding) (internalchannel.CompletionSession, error) {
	if ctx == nil {
		return nil, ErrProtocol
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrRetired
	}
	if _, exists := c.sessions[b.AttemptID]; exists {
		c.mu.Unlock()
		return nil, ErrProtocol
	}
	if err := c.registry.Reserve(ctx, b); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(b.RemainingBudgetMS)*time.Millisecond)
	s := &clientSession{owner: c, binding: b, ctx: ctx, cancel: cancel}
	c.sessions[b.AttemptID] = s
	c.mu.Unlock()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.config.SocketPath)
	if err != nil {
		s.Close()
		return nil, err
	}
	u, ok := conn.(*net.UnixConn)
	if !ok || AuthenticatePeer(u, c.config.Peer) != nil {
		conn.Close()
		s.Close()
		return nil, ErrPeerIdentity
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		conn.Close()
		return nil, ErrRetired
	}
	s.conn = conn
	s.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	s.mu.Unlock()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err == nil {
		err = s.handshake()
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		s.Close()
		return nil, err
	}
	return s, nil
}

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	sessions := make([]*clientSession, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	c.mu.Unlock()
	for _, s := range sessions {
		s.Close()
	}
	c.registry.Close()
}

type clientSession struct {
	owner           *Client
	binding         internalchannel.Binding
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.Mutex
	conn            net.Conn
	stop            func() bool
	closed, waiting bool
}

func (s *clientSession) send(kind string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return ErrProtocol
	}
	return Write(s.conn, Message{Version: "UIE/1", Kind: kind, MessageID: s.binding.AttemptID, SensorEpoch: s.binding.Plan.SensorEpoch, Payload: b})
}

func (s *clientSession) receive(kind string, payload any) error {
	m, err := Read(s.conn)
	if err != nil {
		return err
	}
	if m.Kind != kind || m.MessageID != s.binding.AttemptID || m.SensorEpoch != s.binding.Plan.SensorEpoch {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(m.Payload))
	d.DisallowUnknownFields()
	if err = d.Decode(payload); err != nil {
		return ErrProtocol
	}
	return nil
}

func (s *clientSession) handshake() error {
	want := Capabilities{Plan: s.binding.Plan, Namespace: s.binding.NetworkNamespace, ParserCompletion: true, DetectionCompletion: true, StreamDigest: true, GapTracking: true, FinalAlerts: true}
	if err := s.send("HELLO", want); err != nil {
		return err
	}
	var caps Capabilities
	if err := s.receive("CAPABILITIES", &caps); err != nil {
		return err
	}
	if caps != want {
		return internalchannel.ErrCapabilityMissing
	}
	if err := s.send("REGISTER", s.binding); err != nil {
		return err
	}
	var ack internalchannel.Binding
	if err := s.receive("REGISTER_ACK", &ack); err != nil {
		return err
	}
	if ack != s.binding {
		return ErrProtocol
	}
	return s.owner.registry.Acknowledge(s.binding)
}

type ResultPayload struct {
	Sequence uint64                  `json:"sequence"`
	Receipt  internalchannel.Receipt `json:"receipt"`
}

func (s *clientSession) Wait(ctx context.Context) (internalchannel.Receipt, error) {
	if ctx == nil {
		return internalchannel.Receipt{}, ErrProtocol
	}
	s.mu.Lock()
	if s.closed || s.waiting {
		s.mu.Unlock()
		return internalchannel.Receipt{}, ErrRetired
	}
	s.waiting = true
	conn := s.conn
	s.mu.Unlock()
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var result ResultPayload
	if err := s.receive("RESULT", &result); err != nil {
		if ctx.Err() != nil {
			return internalchannel.Receipt{}, ctx.Err()
		}
		if s.ctx.Err() != nil {
			return internalchannel.Receipt{}, s.ctx.Err()
		}
		return internalchannel.Receipt{}, err
	}
	if result.Receipt.Binding != s.binding {
		return internalchannel.Receipt{}, ErrProtocol
	}
	if err := s.owner.registry.Publish(result.Sequence, result.Receipt); err != nil {
		return internalchannel.Receipt{}, err
	}
	receipt, err := s.owner.registry.Wait(ctx, s.binding)
	if err != nil {
		return internalchannel.Receipt{}, err
	}
	// Preserve terminal evidence if its ACK fails. The channel decides whether
	// a validated early DENY can survive a subsequent transport error.
	err = s.send("RESULT_ACK", struct {
		Sequence uint64 `json:"sequence"`
	}{result.Sequence})
	return receipt, err
}

func (s *clientSession) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	if s.stop != nil {
		s.stop()
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
	s.mu.Unlock()
	s.owner.registry.Cancel(s.binding)
	s.owner.mu.Lock()
	delete(s.owner.sessions, s.binding.AttemptID)
	s.owner.mu.Unlock()
}
