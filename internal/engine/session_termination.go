package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kltngfw/ngfw/internal/conntrack"
	"github.com/kltngfw/ngfw/internal/session"
)

// TerminateContext is the operator's "end session" action. RevokeContext alone
// deliberately retains conntrack; ending a session additionally requires an
// acknowledged kernel deletion before removing its active snapshot.
func (r *Runtime) TerminateContext(ctx context.Context, id, reason string) error {
	deleter, ok := r.Source.(conntrack.DeleteSource)
	if !ok {
		return errors.New("conntrack source does not support session termination")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Serialize with event/dump merges, including a DESTROY delivered before
	// CT_DELETE's ACK. The store close below therefore runs exactly once.
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	value, ok := r.Store.Get(id)
	if !ok {
		return session.ErrSessionMissing
	}
	if value.Identity.ID == 0 {
		return conntrack.ErrAmbiguousIdentity
	}
	if err := r.RevokeContext(ctx, id, reason); err != nil {
		return err
	}
	if err := deleter.Delete(ctx, conntrack.Identity(value.Identity)); err != nil {
		// Keep the DROP guard and snapshot when deletion fails. The caller must
		// receive an error rather than a success notification or a hidden row.
		return fmt.Errorf("session blocked but conntrack termination failed: %w", err)
	}
	if r.activeResync != nil {
		r.activeResync.touch(value.Identity)
	}
	if closed, ok := r.Store.Close(value.Identity, reason, time.Now().UTC()); ok {
		r.releaseClosedSession(closed, reason)
	}
	return nil
}
