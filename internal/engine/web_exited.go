package engine

import (
	"context"
	"fmt"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/bridge"
	web "github.com/kltngfw/ngfw/internal/webinspection/runtime"
)

type drainOwner struct {
	id, digest string
	exited     <-chan struct{}
	verify     func(WebPreparation) error
}

func (a *WebActivation) verifyExitedWeb(p WebPreparation) error {
	parent := a.deployment.CgroupParent
	if err := web.VerifyGenerationGone(parent, p.GroupPath, p.GroupParentDev, p.GroupParentIno, p.Peer); err != nil {
		return err
	}
	return web.VerifyWebSubtreesIdle(parent)
}

// Use the same kernel evidence as crash recovery, plus the owned child's Wait.
// Never manufacture a daemon receipt or infer exit from a missing heartbeat.
func (s *GateService) finishExitedWeb(ctx context.Context, b WebBarrier, v *webRuntimeRecord, owner *drainOwner) error {
	if owner == nil || owner.verify == nil || ctx.Err() != nil {
		return domain.ErrWebUnavailable
	}
	select {
	case <-owner.exited:
	default:
		return domain.ErrWebUnavailable
	}
	l, r := s.WebReleases, s.WebRuntimes
	r.mu.Lock()
	p := cloneWebPreparation(v.preparation)
	r.mu.Unlock()
	if p.ID != owner.id || uint64(p.Supervisor.Generation) != b.Previous || len(p.Expected.Peers) != 1 || p.Expected.Peers[0] != p.Supervisor {
		return domain.ErrWebConflict
	}
	if err := owner.verify(p); err != nil {
		return fmt.Errorf("web generation %d exited, could not verify empty cgroups: %w", b.Previous, err)
	}
	// Revalidate both owners after filesystem IO, in the publication lock order.
	l.mu.Lock()
	defer l.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.barrier == nil || *l.barrier != b || l.generation != b.Previous || len(l.peers) != 1 ||
		r.accepted != v || r.staged != nil || v.poisoned || v.digest != owner.digest || v.command != "QUIESCE" || v.barrierID != b.ID {
		return domain.ErrWebConflict
	}
	if _, found := l.peers[p.Supervisor]; !found {
		return ErrWebRelease
	}
	return l.finishBarrierLocked(map[bridge.RuntimeBinding]bool{p.Supervisor: true})
}
