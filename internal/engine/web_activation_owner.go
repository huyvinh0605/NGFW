package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
)

// WebActivation owns daemon handles across transactions. The registry owns
// authenticated observations and the release ledger owns forwarding rights.
type WebActivation struct {
	mu               sync.Mutex
	service          *RuntimeServiceAdapter
	deployment       WebDeployment
	active, staged   *PreparedWebGeneration
	stagedGeneration uint64
	stagedConfig     string
	legacyHandoff    string
	restoreProof     *WebPreparation
}

func (s *RuntimeServiceAdapter) InstallWebActivation(d WebDeployment) (*WebActivation, error) {
	if s == nil || s.Gate == nil || s.Config == nil || s.Gate.WebRuntimes == nil || s.Gate.WebReleases == nil || d.Capacity == nil || s.webActivation != nil {
		return nil, domain.ErrWebUnavailable
	}
	a := &WebActivation{service: s, deployment: d}
	s.webActivation = a
	return a, nil
}

func (a *WebActivation) Prepare(ctx context.Context, c domain.Config, g uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.service
	if !domain.RequiresWebRuntime(c) && a.active == nil && a.staged == nil {
		return nil
	}
	digest, err := configWebDigest(c)
	if err != nil {
		return err
	}
	if a.staged != nil {
		if a.stagedGeneration == g && a.stagedConfig == digest {
			_, err := s.Gate.PreparedWebSelector(ctx, c, g)
			return err
		}
		if err := a.abortStageLocked(ctx); err != nil {
			return err
		}
	}
	if !domain.RequiresWebRuntime(c) {
		// Existing runtime must stop writing before a direct/legacy selector can own traffic.
		if a.active == nil {
			return nil
		}
		old := s.Config.Running()
		if _, err := a.drain(ctx, g, old); err != nil {
			return fmt.Errorf("web drain before disabling inspection generation %d: %w", g, err)
		}
		return a.active.Close(ctx)
	}
	program, err := s.compileProgram(c, g)
	if err != nil {
		return err
	}
	// Check ports on the same M2 program that was compiled with Admission/M5.
	plan, err := connectivity.CompileWebPlan(c, program, g)
	if err != nil {
		return err
	}
	tlsRequired, err := webTLSRequired(plan, program)
	if err != nil {
		return err
	}
	if tlsRequired && a.deployment.TLS == nil {
		return domain.ErrWebUnavailable
	}
	old := s.Config.Running()
	if a.active == nil && (domain.RequiresWebRuntime(old) || domain.UsesM4(old) && domain.EffectiveWebBackend(old) == domain.WebBackendLegacy) && a.legacyHandoff == "" {
		if domain.RequiresWebRuntime(old) {
			return domain.ErrWebUnavailable
		}
		a.legacyHandoff, err = s.Gate.quiesceLegacy(ctx, s.Config.Version().Version, g)
		if err != nil {
			return err
		}
	}
	if _, err = a.drain(ctx, g, c); err != nil {
		return fmt.Errorf("web drain generation %d: %w", g, err)
	}
	if a.active != nil {
		if err = a.active.Close(ctx); err != nil {
			return err
		}
	}
	a.staged, a.stagedGeneration, a.stagedConfig = nil, g, digest
	a.staged, err = s.Gate.PrepareWebGeneration(ctx, c, program, a.deployment)
	if err != nil {
		return errors.Join(err, a.abortStageLocked(ctx))
	}
	return nil
}

func (a *WebActivation) drain(ctx context.Context, g uint64, c domain.Config) (WebBarrier, error) {
	if c.RequestGate != nil && c.RequestGate.WebInspection != nil {
		bounded, cancel := context.WithTimeout(ctx, time.Duration(c.RequestGate.WebInspection.DrainTimeoutMS)*time.Millisecond)
		defer cancel()
		ctx = bounded
	}
	var owner *drainOwner
	if active := a.active; active != nil && active.Process != nil {
		owner = &drainOwner{id: active.ID, digest: active.Digest, exited: active.Process.Reaped(), verify: a.verifyExitedWeb}
	}
	return a.service.Gate.drainWebGeneration(ctx, g, owner)
}

func (a *WebActivation) abortStageLocked(ctx context.Context) error {
	if a.staged == nil {
		return nil
	}
	r := a.service.Gate.WebRuntimes
	r.mu.Lock()
	if v := r.accepted; v != nil && v.digest == a.staged.Digest {
		r.mu.Unlock()
		return domain.ErrWebConflict
	}
	if v := r.staged; v != nil && v.preparation.ID == a.staged.ID && v.digest == a.staged.Digest {
		r.staged = nil
	}
	r.mu.Unlock()
	if err := a.staged.Close(ctx); err != nil {
		return err
	}
	a.staged = nil
	return nil
}

// Finish moves the owner only after the existing finalizer published the
// registered identity and the ledger opened this generation's permissions.
func (a *WebActivation) Finish(c domain.Config, g uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !domain.RequiresWebRuntime(c) {
		if a.active == nil {
			l := a.service.Gate.WebReleases
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.barrier == nil {
				return nil
			}
			if !l.barrierComplete || len(l.peers) != 0 || l.barrier.Next != g {
				return domain.ErrWebConflict
			}
			a.restoreProof = nil
			l.generation = g
			l.barrier = nil
			l.barrierComplete = false
			return nil
		}
		if err := a.service.Gate.retireWebGeneration(a.active, g); err != nil {
			return err
		}
		a.active = nil
		return nil
	}
	if a.staged == nil || a.stagedGeneration != g {
		return domain.ErrWebConflict
	}
	approved, err := a.service.Gate.WebRuntimes.Acceptance()
	if err != nil || approved.descriptorDigest != a.staged.Digest || approved.preparationID != a.staged.ID {
		return domain.ErrWebConflict
	}
	a.active, a.staged = a.staged, nil
	a.restoreProof = nil
	a.service.Gate.endLegacyHandoff(a.legacyHandoff)
	a.legacyHandoff = ""
	return nil
}

func (s *GateService) retireWebGeneration(old *PreparedWebGeneration, g uint64) error {
	l, r := s.WebReleases, s.WebRuntimes
	l.mu.Lock()
	defer l.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if l.barrier == nil || l.barrier.Next != g || !l.barrierComplete || r.accepted == nil || r.accepted.digest != old.Digest || r.accepted.barrierID != l.barrier.ID || r.staged != nil {
		return domain.ErrWebConflict
	}
	r.accepted = nil
	clear(l.peers)
	l.barrier = nil
	l.barrierComplete = false
	l.generation = g
	return nil
}

// Shutdown closes owned resources after fencing the IPC authorization path.
func (a *WebActivation) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.service.Gate.WebRuntimes
	r.mu.Lock()
	for _, v := range []*webRuntimeRecord{r.staged, r.accepted} {
		if v != nil {
			v.poisoned = true
		}
	}
	r.mu.Unlock()
	return errors.Join(a.staged.Close(ctx), a.active.Close(ctx))
}
