package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection/completion"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	"github.com/kltngfw/ngfw/internal/webinspection/control"
)

// WebPreparation is installed by the local activation owner after verifying
// resource receipts. It is not accepted from IPC. Expected.ValidUntil must be
// zero: only the engine's heartbeat receipt time can produce an expiry.
type WebPreparation struct {
	GroupPath                    string `json:",omitempty"`
	GroupParentDev               uint64 `json:",omitempty"`
	GroupParentIno               uint64 `json:",omitempty"`
	CandidateDigest              string `json:",omitempty"`
	ID                           string
	Supervisor                   bridge.RuntimeBinding
	Peer                         completion.PeerIdentity
	Expected                     WebRuntimeAcceptance
	Components                   control.Components
	MaxActive, MaxPending        uint32
	MaxRawBytes, MaxDecodedBytes uint64
	CAFingerprint                string
}
type webRuntimeRecord struct {
	preparation     WebPreparation
	digest, command string
	barrierID       string
	beat            control.Heartbeat
	received        time.Time
	poisoned        bool
}

// WebRuntimeRegistry is bounded to accepted+staged runtimes. It never changes
// nftables, Running, conntrack or a release barrier. Activation must explicitly
// request ACTIVE and later accept it; a heartbeat alone cannot publish policy.
type WebRuntimeRegistry struct {
	mu               sync.Mutex
	accepted, staged *webRuntimeRecord
	now              func() time.Time
}

func NewWebRuntimeRegistry() *WebRuntimeRegistry { return &WebRuntimeRegistry{now: time.Now} }

func cloneWebAcceptance(a WebRuntimeAcceptance) WebRuntimeAcceptance {
	a.Peers = append([]bridge.RuntimeBinding(nil), a.Peers...)
	rules := make(map[string]string, len(a.ProfileRules))
	for p, r := range a.ProfileRules {
		rules[p] = r
	}
	a.ProfileRules = rules
	return a
}
func cloneWebPreparation(p WebPreparation) WebPreparation {
	p.Expected = cloneWebAcceptance(p.Expected)
	p.Components = append(control.Components(nil), p.Components...)
	return p
}
func validWebPreparation(p WebPreparation) bool {
	a := p.Expected
	if a.preparationID != "" || a.descriptorDigest != "" || !domain.ValidGateInstanceID(p.ID) || p.Supervisor.Validate() != nil || p.Peer.PID < 1 || p.Peer.StartTicks == 0 || p.Peer.BootID == "" || !a.ValidUntil.IsZero() || a.NamespaceInode == 0 || len(a.BundleID) == 0 || len(a.BundleID) > 64 || !control.Digest(a.BundleDigest) || len(a.Peers) < 1 || len(a.Peers) > 64 || len(a.ProfileRules) < 1 || len(a.ProfileRules) > 16 || (!a.HTTPReady && !a.TLSReady) || a.HTTPReady && (!a.HTTPListener.IsValid() || a.HTTPListener.Port() == 0) || a.TLSReady && (!a.HTTPSListener.IsValid() || a.HTTPSListener.Port() == 0) || p.MaxActive < 1 || p.MaxActive > 1024 || p.MaxPending > 128 || p.MaxRawBytes < 1 || p.MaxRawBytes > 1<<30 || p.MaxDecodedBytes < 1 || p.MaxDecodedBytes > 1<<30 || p.CAFingerprint != "" && !control.Digest(p.CAFingerprint) {
		return false
	}
	seen := map[string]bool{}
	for _, peer := range a.Peers {
		if peer.Validate() != nil || peer.EngineInstanceID != p.Supervisor.EngineInstanceID || peer.Generation != p.Supervisor.Generation || peer.RuntimeEpoch != p.Supervisor.RuntimeEpoch || seen[peer.WorkerEpoch] {
			return false
		}
		seen[peer.WorkerEpoch] = true
	}
	for profile, rules := range a.ProfileRules {
		if !control.Digest(profile) || !control.Digest(rules) {
			return false
		}
	}
	if len(p.Components) != 4 {
		return false
	}
	seen = map[string]bool{}
	for _, c := range p.Components {
		if c.Validate() != nil || seen[c.Kind] || c.Ready != c.Processes || c.Quarantined != 0 {
			return false
		}
		seen[c.Kind] = true
		if c.Kind == "NATIVE" && int(c.Processes) < len(a.ProfileRules) {
			return false
		}
		if c.Kind == "SQUID" && int(c.Processes) != len(a.Peers) {
			return false
		}
	}
	return true
}

func (r *WebRuntimeRegistry) Stage(p WebPreparation) (string, error) {
	if r == nil || !validWebPreparation(p) {
		return "", domain.ErrWebUnavailable
	}
	p = cloneWebPreparation(p)
	raw, err := json.Marshal(p)
	if err != nil {
		return "", domain.ErrWebUnavailable
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.staged != nil {
		if r.staged.digest == digest {
			return digest, nil
		}
		return "", domain.ErrWebConflict
	}
	if r.accepted != nil {
		a := r.accepted.preparation
		if p.Supervisor.EngineInstanceID != a.Supervisor.EngineInstanceID || p.Supervisor.Generation <= a.Supervisor.Generation || p.Supervisor.RuntimeEpoch == a.Supervisor.RuntimeEpoch || p.ID == a.ID {
			return "", domain.ErrWebConflict
		}
	}
	r.staged = &webRuntimeRecord{preparation: p, digest: digest, command: "PREPARE"}
	return digest, nil
}
func (r *WebRuntimeRegistry) find(id string) *webRuntimeRecord {
	if r.staged != nil && r.staged.preparation.ID == id {
		return r.staged
	}
	if r.accepted != nil && r.accepted.preparation.ID == id {
		return r.accepted
	}
	return nil
}

// Authorize authenticates before reading a control frame. Observe verifies the
// selected owner again, so a concurrent stage replacement cannot change roles.
func (r *WebRuntimeRegistry) Authorize(conn *net.UnixConn) error {
	if r == nil {
		return domain.ErrWebUnavailable
	}
	r.mu.Lock()
	var peers []completion.PeerIdentity
	for _, v := range []*webRuntimeRecord{r.accepted, r.staged} {
		if v != nil {
			peers = append(peers, v.preparation.Peer)
		}
	}
	r.mu.Unlock()
	for _, p := range peers {
		if completion.AuthenticatePeer(conn, p) == nil {
			return nil
		}
	}
	return domain.ErrWebUnavailable
}
func (r *WebRuntimeRegistry) Observe(ctx context.Context, conn *net.UnixConn, h control.Heartbeat) (control.Directive, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || h.Validate() != nil {
		return control.Directive{}, domain.ErrWebUnavailable
	}
	r.mu.Lock()
	v := r.find(h.PreparationID)
	var peer completion.PeerIdentity
	if v != nil {
		peer = v.preparation.Peer
	}
	r.mu.Unlock()
	if v == nil || completion.AuthenticatePeer(conn, peer) != nil {
		return control.Directive{}, domain.ErrWebUnavailable
	}
	return r.record(ctx, v, h)
}

// record is deliberately private; only Observe's kernel-authenticated path
// calls it in production. Tests can drive deterministic engine receipt times.
func (r *WebRuntimeRegistry) record(ctx context.Context, v *webRuntimeRecord, h control.Heartbeat) (control.Directive, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || h.Validate() != nil || r.find(h.PreparationID) != v || v.poisoned || h.Sequence <= v.beat.Sequence {
		return control.Directive{}, domain.ErrWebUnavailable
	}
	p := v.preparation
	valid := h.Runtime == p.Supervisor && h.DescriptorDigest == v.digest && h.ActiveRequests <= p.MaxActive && h.PendingJobs <= p.MaxPending && uint64(h.RawBytes) <= p.MaxRawBytes && uint64(h.DecodedBytes) <= p.MaxDecodedBytes && h.CAFingerprint == p.CAFingerprint && (!h.HTTPReady || p.Expected.HTTPReady) && (!h.TLSReady || p.Expected.TLSReady)
	for _, want := range p.Components {
		found := false
		for _, got := range h.Components {
			if got.Kind == want.Kind {
				found = got.Epoch == want.Epoch && got.ArtifactDigest == want.ArtifactDigest && got.Processes == want.Processes
			}
		}
		valid = valid && found
	}
	valid = valid && (h.ReapedBarrier == "" || h.ReapedBarrier == v.barrierID)
	valid = valid && !(h.Phase == "ACTIVE" && v.command == "PREPARE") && !(h.Phase == "QUIESCED" && v.command != "QUIESCE")
	if !valid {
		v.poisoned = true
		return control.Directive{}, domain.ErrWebUnavailable
	}
	h.Components = append(control.Components(nil), h.Components...)
	v.beat = h
	v.received = r.now()
	return control.Directive{Runtime: h.Runtime, PreparationID: p.ID, DescriptorDigest: v.digest, AckSequence: h.Sequence, Command: v.command, BarrierID: v.barrierID}, nil
}
func (r *WebRuntimeRegistry) healthy(v *webRuntimeRecord, phase string) bool {
	if v == nil || v.poisoned || v.received.IsZero() || r.now().Before(v.received) || r.now().Sub(v.received) >= gateHeartbeatTTL || v.beat.Phase != phase {
		return false
	}
	p, h := v.preparation, v.beat
	if h.HTTPReady != p.Expected.HTTPReady || h.TLSReady != p.Expected.TLSReady {
		return false
	}
	for _, c := range h.Components {
		if c.Ready != c.Processes || c.Quarantined != 0 {
			return false
		}
	}
	return true
}

// RequestActivation is local control-plane authority, never a wire operation.
// The existing activation participant must call it only after kernel/Running
// publication. It does not open the release ledger's barrier.
func (r *WebRuntimeRegistry) RequestActivation(id string) error {
	return r.requestActivation(id, "")
}

func (r *WebRuntimeRegistry) requestActivation(id, digest string) error {
	if r == nil {
		return domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.staged
	if v == nil || v.preparation.ID != id || digest != "" && digest != v.digest {
		return domain.ErrWebConflict
	}
	if v.command == "ACTIVATE" {
		if r.healthy(v, "PREPARED") || r.healthy(v, "ACTIVE") {
			return nil
		}
		return domain.ErrWebUnavailable
	}
	if v.command != "PREPARE" || !r.healthy(v, "PREPARED") {
		return domain.ErrWebUnavailable
	}
	v.command = "ACTIVATE"
	return nil
}
func (r *WebRuntimeRegistry) Accept(id string) error {
	return r.accept(id, "")
}

func (r *WebRuntimeRegistry) accept(id, digest string) error {
	if r == nil {
		return domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.accepted != nil && r.accepted.preparation.ID == id && r.staged == nil {
		if r.accepted.command == "ACTIVATE" && (digest == "" || digest == r.accepted.digest) && r.healthy(r.accepted, "ACTIVE") {
			return nil
		}
		return domain.ErrWebUnavailable
	}
	v := r.staged
	if v == nil || v.preparation.ID != id || digest != "" && digest != v.digest || v.command != "ACTIVATE" || !r.healthy(v, "ACTIVE") {
		return domain.ErrWebUnavailable
	}
	r.accepted = v
	r.staged = nil
	return nil
}
func (r *WebRuntimeRegistry) Quiesce(id string) error {
	if r == nil {
		return domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.find(id)
	if v == nil {
		return domain.ErrWebConflict
	}
	v.command = "QUIESCE"
	return nil
}
func (r *WebRuntimeRegistry) AbortStage(id string) error {
	if r == nil {
		return domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.staged == nil {
		return nil
	}
	if r.staged.preparation.ID != id {
		return domain.ErrWebConflict
	}
	r.staged = nil
	return nil
}
func (r *WebRuntimeRegistry) Acceptance() (WebRuntimeAcceptance, error) {
	if r == nil {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.accepted
	if v == nil || v.command != "ACTIVATE" || !r.healthy(v, "ACTIVE") {
		return WebRuntimeAcceptance{}, domain.ErrWebUnavailable
	}
	a := cloneWebAcceptance(v.preparation.Expected)
	a.preparationID, a.descriptorDigest = v.preparation.ID, v.digest
	a.ValidUntil = v.received.Add(gateHeartbeatTTL)
	return a, nil
}

type WebHealth struct {
	Ready                                  bool
	AcceptedPreparation, StagedPreparation string
	AcceptedSequence, StagedSequence       uint64
	Reason                                 string
}

func (r *WebRuntimeRegistry) Health() WebHealth {
	if r == nil {
		return WebHealth{Reason: "WEB_RUNTIME_NOT_REGISTERED"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := WebHealth{Reason: "WEB_RUNTIME_NOT_ACCEPTED"}
	if r.staged != nil {
		h.StagedPreparation = r.staged.preparation.ID
		h.StagedSequence = uint64(r.staged.beat.Sequence)
	}
	if r.accepted != nil {
		h.AcceptedPreparation = r.accepted.preparation.ID
		h.AcceptedSequence = uint64(r.accepted.beat.Sequence)
		h.Ready = r.accepted.command == "ACTIVATE" && r.healthy(r.accepted, "ACTIVE")
		h.Reason = "WEB_RUNTIME_UNAVAILABLE"
		if h.Ready {
			h.Reason = ""
		}
	}
	return h
}

func (s *GateService) AuthorizeWebSupervisor(conn *net.UnixConn) error {
	if s == nil {
		return domain.ErrWebUnavailable
	}
	return s.WebRuntimes.Authorize(conn)
}

// AuthorizeWebRelay is the request-role authorizer for the composed daemon.
// Registration binds that process to exact Squid runtime identities. It grants
// only transport access: Open/Evaluate/Release still require accepted runtime,
// policy, generation and barrier checks. Control-only servers need not wire it.
func (s *GateService) AuthorizeWebRelay(conn *net.UnixConn) ([]bridge.RuntimeBinding, error) {
	if s == nil || s.WebRuntimes == nil {
		return nil, domain.ErrWebUnavailable
	}
	r := s.WebRuntimes
	r.mu.Lock()
	records := []*webRuntimeRecord{r.accepted, r.staged}
	r.mu.Unlock()
	var peers []bridge.RuntimeBinding
	for _, v := range records {
		if v == nil || completion.AuthenticatePeer(conn, v.preparation.Peer) != nil {
			continue
		}
		r.mu.Lock()
		if r.find(v.preparation.ID) == v && !v.poisoned {
			peers = append(peers, v.preparation.Expected.Peers...)
		}
		r.mu.Unlock()
	}
	if len(peers) == 0 || len(peers) > 64 {
		return nil, domain.ErrWebUnavailable
	}
	return peers, nil
}
func (s *GateService) SyncWebRuntime(ctx context.Context, conn *net.UnixConn, h control.Heartbeat) (control.Directive, error) {
	if s == nil {
		return control.Directive{}, domain.ErrWebUnavailable
	}
	return s.WebRuntimes.Observe(ctx, conn, h)
}
func (s *GateService) WebHealth(ctx context.Context) (WebHealth, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return WebHealth{}, domain.ErrWebUnavailable
	}
	h := s.WebRuntimes.Health()
	if h.Ready {
		a, err := s.WebRuntimes.Acceptance()
		if err == nil && len(a.Peers) > 0 {
			_, _, err = s.webConfig(a.Peers[0])
		} else {
			err = domain.ErrWebUnavailable
		}
		if err != nil {
			h.Ready = false
			h.Reason = "WEB_KERNEL_OR_GENERATION_UNAVAILABLE"
		}
	}
	return h, nil
}

func (r *WebRuntimeRegistry) prepared(id string) (WebPreparation, string, error) {
	if r == nil {
		return WebPreparation{}, "", domain.ErrWebUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v := r.find(id)
	if v == nil {
		return WebPreparation{}, "", domain.ErrWebConflict
	}
	return cloneWebPreparation(v.preparation), v.digest, nil
}
