package engine

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
)

// WebAcceptedSnapshot binds the accepted runtime resources to the exact Running
// configuration. On recovery it is evidence of what must be restored, never
// authority to reuse the recorded PID, permit, or process incarnation.
type WebAcceptedSnapshot struct {
	Version          int
	ConfigDigest     string
	DescriptorDigest string
	Preparation      WebPreparation
	Barrier          WebBarrier
}

func configWebDigest(c domain.Config) (string, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func ReadWebAcceptedSnapshot(dir string, c domain.Config, g uint64) (WebAcceptedSnapshot, error) {
	return readWebSnapshot(dir, c, g, "accepted.json")
}
func readWebSnapshot(dir string, c domain.Config, g uint64, name string) (WebAcceptedSnapshot, error) {
	var out WebAcceptedSnapshot
	cfg, err := configWebDigest(c)
	if err != nil {
		return out, err
	}
	path, err := filepath.Abs(filepath.Join(dir, "web-inspection", name))
	if err != nil {
		return out, err
	}
	payload, err := state.ReadPrivate(path, 256<<10, true)
	if err != nil {
		return out, err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if !json.Valid(payload) || decoder.Decode(&out) != nil || out.Version != 1 || out.ConfigDigest != cfg || out.Preparation.CandidateDigest != cfg || !validWebPreparation(out.Preparation) || uint64(out.Preparation.Supervisor.Generation) != g || out.Barrier.Next != g || out.Barrier.Previous > g || !domain.ValidGateInstanceID(out.Barrier.ID) {
		return WebAcceptedSnapshot{}, domain.ErrWebConflict
	}
	data, err := json.Marshal(out.Preparation)
	if err != nil {
		return WebAcceptedSnapshot{}, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != out.DescriptorDigest {
		return WebAcceptedSnapshot{}, domain.ErrWebConflict
	}
	return out, nil
}

// InstallWebControl is called once at startup before serving IPC. A fresh
// Engine has no registered writer. Recovery still needs dataplane verification
// and a new authenticated process before any peer can obtain a permit.
func (s *GateService) InstallWebControl() error {
	id, err := s.engineInstance()
	if err != nil {
		return err
	}
	if s.WebRuntimes == nil {
		s.WebRuntimes = NewWebRuntimeRegistry()
	}
	if s.WebReleases == nil {
		s.WebReleases = &ReleaseLedger{engine: id, limit: 10000, retention: time.Minute, peers: make(map[bridge.RuntimeBinding]struct{}), records: make(map[string]*webReleaseRecord), order: list.New(), now: time.Now}
	}
	return nil
}

// FinalizeWebGeneration runs only in the existing serialized activation path.
// Verify the matching ACTIVE ACK and completed old-writer barrier before the
// dataplane finalizer. Persist the accepted identity before granting permits.
func (s *GateService) FinalizeWebGeneration(ctx context.Context, c domain.Config, g uint64, dir string, finalize func(context.Context, domain.Config, uint64) error) error {
	if ctx == nil || finalize == nil || s == nil || s.WebRuntimes == nil || s.WebReleases == nil || !domain.UsesWebInspection(c) {
		return domain.ErrWebUnavailable
	}
	r, l := s.WebRuntimes, s.WebReleases
	r.mu.Lock()
	v := r.staged
	if v == nil {
		v = r.accepted
	}
	if v == nil || v.command != "ACTIVATE" || uint64(v.preparation.Supervisor.Generation) != g || !r.healthy(v, "ACTIVE") {
		r.mu.Unlock()
		return domain.ErrWebUnavailable
	}
	p, digest := cloneWebPreparation(v.preparation), v.digest
	r.mu.Unlock()
	if err := s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	l.mu.Lock()
	if l.barrier == nil || !l.barrierComplete || l.barrier.Next != g || l.engine != p.Supervisor.EngineInstanceID {
		l.mu.Unlock()
		return ErrWebRelease
	}
	barrier := *l.barrier
	l.mu.Unlock()
	if err := finalize(ctx, c, g); err != nil {
		return err
	}
	if err := s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	cfg, err := configWebDigest(c)
	if err != nil {
		return err
	}
	data, err := json.Marshal(WebAcceptedSnapshot{Version: 1, ConfigDigest: cfg, DescriptorDigest: digest, Preparation: p, Barrier: barrier})
	if err != nil {
		return err
	}
	path, err := filepath.Abs(filepath.Join(dir, "web-inspection", "accepted.json"))
	if err != nil {
		return err
	}
	if old, e := state.ReadPrivate(path, 256<<10, true); e == nil {
		if !bytes.Equal(old, data) {
			if e = state.AtomicPrivate(filepath.Join(filepath.Dir(path), "previous.json"), old); e != nil {
				return e
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if err = state.AtomicPrivate(path, data); err != nil {
		return err
	}
	if err = s.verifyPublishedWeb(ctx, p, digest); err != nil {
		return err
	}
	stored, err := ReadWebAcceptedSnapshot(dir, c, g)
	if err != nil {
		return err
	}
	if stored.DescriptorDigest != digest || stored.Barrier != barrier {
		return domain.ErrWebConflict
	}
	peers, engine, generation, err := releasePeers(p.Expected.Peers)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || l.barrier == nil || *l.barrier != barrier || !l.barrierComplete || l.engine != engine || barrier.Next != generation || r.staged != v || v.digest != digest || v.command != "ACTIVATE" || !r.healthy(v, "ACTIVE") {
		return domain.ErrWebConflict
	}
	observed := p.Expected
	observed.preparationID, observed.descriptorDigest = p.ID, digest
	if !s.webKernelMatches(p.Supervisor, observed) {
		return domain.ErrWebUnavailable
	}
	r.accepted, r.staged = v, nil
	l.peers, l.generation = peers, generation
	l.barrier, l.barrierComplete = nil, false
	return nil
}

func matchingAcceptedWeb(dir string, c domain.Config, g uint64, digest string) (WebAcceptedSnapshot, error) {
	for _, name := range []string{"accepted.json", "previous.json"} {
		saved, err := readWebSnapshot(dir, c, g, name)
		if err == nil && saved.DescriptorDigest == digest {
			return saved, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, domain.ErrWebConflict) {
			return WebAcceptedSnapshot{}, err
		}
	}
	return WebAcceptedSnapshot{}, domain.ErrWebConflict
}
