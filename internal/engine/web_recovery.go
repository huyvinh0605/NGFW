package engine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
	web "github.com/kltngfw/ngfw/internal/webinspection/runtime"
)

// Fresh processes must reproduce every policy-visible property of the accepted
// preparation. Only ephemeral process, cgroup and IPC identities may change.
func equivalentWebRuntime(previous, staged WebPreparation) bool {
	a, b := cloneWebPreparation(previous), cloneWebPreparation(staged)
	if len(a.Components) != len(b.Components) || len(a.Expected.Peers) != 1 || len(b.Expected.Peers) != 1 {
		return false
	}
	a.ID = b.ID
	a.Peer = b.Peer
	a.Supervisor = b.Supervisor
	a.Expected.Peers = b.Expected.Peers
	a.GroupPath = b.GroupPath
	a.GroupParentDev = b.GroupParentDev
	a.GroupParentIno = b.GroupParentIno
	for i := range a.Components {
		a.Components[i].Epoch = b.Components[i].Epoch
	}
	return reflect.DeepEqual(a, b)
}

// Keep one bounded lineage for a restart interrupted after kernel or routing
// persistence but before web finalization. Both endpoints are process receipts
// for the same previously accepted config, policy, resources and generation.
type webRecoveryLink struct {
	Base     string
	From, To domain.WebKernelReceipt
}

func (a *WebActivation) acceptedForRestart(c domain.Config, pin domain.WebKernelReceipt) (WebAcceptedSnapshot, error) {
	saved, err := matchingAcceptedWeb(a.deployment.StateDir, c, pin.Generation, pin.DescriptorDigest)
	if err == nil {
		p := saved.Preparation
		if pin.EngineInstanceID == p.Supervisor.EngineInstanceID && pin.RuntimeEpoch == p.Supervisor.RuntimeEpoch && pin.PreparationID == p.ID && pin.NamespaceInode == p.Expected.NamespaceInode && pin.BundleDigest == p.Expected.BundleDigest && pin.HTTPListener == p.Expected.HTTPListener && pin.HTTPSListener == p.Expected.HTTPSListener {
			return saved, nil
		}
		return WebAcceptedSnapshot{}, domain.ErrWebConflict
	}
	path, e := filepath.Abs(filepath.Join(a.deployment.StateDir, "web-inspection", "rebind.json"))
	if e != nil {
		return WebAcceptedSnapshot{}, e
	}
	raw, e := state.ReadPrivate(path, 8192, true)
	var link webRecoveryLink
	if e != nil || json.Unmarshal(raw, &link) != nil || (link.To != pin && link.From != pin) {
		return WebAcceptedSnapshot{}, err
	}
	return matchingAcceptedWeb(a.deployment.StateDir, c, pin.Generation, link.Base)
}

func (a *WebActivation) MatchesAccepted(c domain.Config, pin domain.WebKernelReceipt) bool {
	_, err := a.acceptedForRestart(c, pin)
	return err == nil
}

func (a *WebActivation) Recover(ctx context.Context, c domain.Config, program connectivity.Program, pin domain.WebKernelReceipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active != nil || a.staged != nil {
		return domain.ErrWebConflict
	}
	if program.Generation != pin.Generation {
		return domain.ErrWebConflict
	}
	saved, err := a.acceptedForRestart(c, pin)
	if err != nil {
		return err
	}
	p := saved.Preparation
	if err = web.VerifyGenerationGone(a.deployment.CgroupParent, p.GroupPath, p.GroupParentDev, p.GroupParentIno, p.Peer); err != nil {
		return err
	}
	if err = web.VerifyWebSubtreesIdle(a.deployment.CgroupParent); err != nil {
		return err
	}
	if _, err = a.drain(ctx, program.Generation, c); err != nil {
		return err
	}
	a.stagedGeneration, a.stagedConfig = program.Generation, saved.ConfigDigest
	gate := a.service.Gate
	a.staged, err = gate.PrepareWebGeneration(ctx, c, program, a.deployment)
	if err == nil {
		staged, _, e := gate.WebRuntimes.prepared(a.staged.ID)
		if e != nil {
			err = e
		} else if !equivalentWebRuntime(p, staged) {
			err = domain.ErrWebConflict
		}
	}
	if err == nil {
		var next domain.WebKernelReceipt
		next, err = gate.PreparedWebSelector(ctx, c, pin.Generation)
		if err == nil {
			path, e := filepath.Abs(filepath.Join(a.deployment.StateDir, "web-inspection", "rebind.json"))
			if e != nil {
				err = e
			} else {
				var raw []byte
				raw, err = json.Marshal(webRecoveryLink{Base: saved.DescriptorDigest, From: pin, To: next})
				if err == nil {
					err = state.AtomicPrivate(path, raw)
				}
			}
		}
	}
	if err != nil {
		return errors.Join(err, a.abortStageLocked(ctx))
	}
	return nil
}

// prepareRollback runs under the outer config transaction. Keep the release
// fence continuously closed while replacing a failed, unpublished writer.
func (a *WebActivation) prepareRollback(ctx context.Context, c domain.Config, g uint64) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	gate := a.service.Gate
	l, r := gate.WebReleases, gate.WebRuntimes
	l.mu.Lock()
	var fence WebBarrier
	if l.barrier != nil {
		fence = *l.barrier
	}
	l.mu.Unlock()
	if fence.ID == "" && a.legacyHandoff == "" && a.staged == nil {
		return false, nil
	}
	if err := a.abortStageLocked(ctx); err != nil {
		return true, err
	}
	if fence.ID == "" {
		gate.endLegacyHandoff(a.legacyHandoff)
		a.legacyHandoff = ""
		return true, nil
	}
	if _, err := a.drain(ctx, fence.Next, c); err != nil {
		return true, err
	}
	if err := a.active.Close(ctx); err != nil {
		return true, err
	}
	var previous WebPreparation
	if domain.RequiresWebRuntime(c) {
		if a.active == nil && a.restoreProof == nil {
			return true, domain.ErrWebConflict
		}
		if a.restoreProof != nil {
			previous = cloneWebPreparation(*a.restoreProof)
		} else {
			var err error
			previous, _, err = r.prepared(a.active.ID)
			if err != nil {
				return true, err
			}
			_, err = matchingAcceptedWeb(a.deployment.StateDir, c, uint64(previous.Supervisor.Generation), a.active.Digest)
			if err != nil {
				return true, err
			}
		}
		hash, err := configWebDigest(c)
		if err != nil || previous.CandidateDigest != hash {
			return true, domain.ErrWebConflict
		}
		a.restoreProof = &previous
	}
	l.mu.Lock()
	r.mu.Lock()
	if l.barrier == nil || *l.barrier != fence || !l.barrierComplete || r.staged != nil || g == 0 || g < fence.Previous ||
		(r.accepted != nil && (a.active == nil || r.accepted.digest != a.active.Digest || r.accepted.barrierID != fence.ID)) {
		r.mu.Unlock()
		l.mu.Unlock()
		return true, domain.ErrWebConflict
	}
	// All peers under the previous barrier were drained. Their records remain
	// available for diagnostics, but their epochs can never be reused.
	r.accepted = nil
	clear(l.peers)
	l.barrier.Next = g
	r.mu.Unlock()
	l.mu.Unlock()
	gate.endLegacyHandoff(a.legacyHandoff)
	a.legacyHandoff = ""
	a.active = nil
	if !domain.RequiresWebRuntime(c) {
		return true, nil
	}
	program, err := a.service.compileProgram(c, g)
	if err != nil {
		return true, err
	}
	a.stagedGeneration = g
	a.stagedConfig = previous.CandidateDigest
	a.staged, err = gate.PrepareWebGeneration(ctx, c, program, a.deployment)
	if err == nil {
		restored, _, e := r.prepared(a.staged.ID)
		if e != nil {
			err = e
		} else if !equivalentWebRuntime(previous, restored) {
			err = domain.ErrWebConflict
		}
	}
	if err != nil {
		return true, errors.Join(err, a.abortStageLocked(ctx))
	}
	return true, nil
}

// The manager may already have attempted kernel compensation. Reconcile
// Running after its callback returns, before the next config writer enters.
func (s *RuntimeServiceAdapter) recoverUnpublishedWeb() (bool, error) {
	if s.webActivation == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c, v := s.Config.RunningSnapshot()
	changed, err := s.webActivation.prepareRollback(ctx, c, v.Version)
	if !changed || err != nil {
		return changed, err
	}
	if err = s.applyConfig(ctx, c, v.Version); err != nil {
		return true, err
	}
	if domain.RequiresWebRuntime(c) {
		if s.Gate.RefreshWebKernel != nil {
			s.Gate.RefreshWebKernel(ctx)
		}
		if err = s.Gate.AfterActivateWeb(ctx, c, v.Version); err != nil {
			return true, err
		}
	}
	return true, s.finalizeConfig(ctx, c, v.Version)
}
