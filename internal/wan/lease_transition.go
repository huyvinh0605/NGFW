package wan

import (
	"context"
	"reflect"
	"slices"

	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

// LeaseIdentity is derived from an exact side of a durable activation record.
// Generation alone cannot authorize restoration of a private lease.
type LeaseIdentity struct {
	Generation   ns.Generation
	IntentDigest string
}

func ECMPSelected(c domain.Config) bool {
	return domain.UsesNetworkServices(c) && c.NetworkServices.WAN != nil &&
		c.NetworkServices.WAN.Enabled && c.NetworkServices.WAN.Mode == "FRR_ECMP"
}

func IdentityFor(c domain.Config, generation ns.Generation) LeaseIdentity {
	if !ECMPSelected(c) {
		return LeaseIdentity{}
	}
	return LeaseIdentity{Generation: generation, IntentDigest: ns.ConfigDigest(c)}
}

func SameLeaseScope(old, target domain.Config) bool {
	if !ECMPSelected(old) || !ECMPSelected(target) || !reflect.DeepEqual(old.Interfaces, target.Interfaces) {
		return false
	}
	oldIDs, nextIDs := map[string]bool{}, map[string]bool{}
	for _, path := range old.NetworkServices.WAN.Paths {
		oldIDs[path.InterfaceID] = true
	}
	for _, path := range target.NetworkServices.WAN.Paths {
		nextIDs[path.InterfaceID] = true
	}
	return reflect.DeepEqual(oldIDs, nextIDs)
}

func (r LeaseReceipt) identity() LeaseIdentity {
	return LeaseIdentity{Generation: r.Generation, IntentDigest: r.IntentDigest}
}

// RequireOwnedLease checks the durable identity without assuming the boot or
// kernel still matches it. It is used when starting from a finalized config.
func (l *SysctlLease) RequireOwnedLease(c domain.Config, generation ns.Generation) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, exists, err := l.load()
	if err != nil {
		return err
	}
	if !exists || w.Phase != "ACTIVE" || w.Receipt.identity() != IdentityFor(c, generation) {
		return wanError("RECOVER", ns.ErrRecovery)
	}
	return nil
}

// VerifyConfig verifies effective host settings for the exact Running intent.
// Passing a disabled intent verifies that no owned lease is active.
func (l *SysctlLease) VerifyConfig(ctx context.Context, c domain.Config, generation ns.Generation) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, exists, err := l.load()
	if err != nil {
		return err
	}
	want := IdentityFor(c, generation)
	if want.Generation == 0 && !exists {
		return ctx.Err()
	}
	if !exists || w.Phase != "ACTIVE" || w.Receipt.identity() != want {
		return wanError("VERIFY", ns.ErrRecovery)
	}
	return l.verify(ctx, w.Receipt)
}

// RenewGeneration transfers an unchanged, verified lease to the new exact
// intent. The original baseline remains pinned and procfs is never written.
func (l *SysctlLease) RenewGeneration(ctx context.Context, old, target domain.Config, before, after ns.Generation) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !SameLeaseScope(old, target) || before == 0 || after <= before {
		return wanError("RENEW", ns.ErrConflict)
	}
	w, exists, err := l.load()
	if err != nil {
		return err
	}
	if !exists || w.Phase != "ACTIVE" || w.Receipt.identity() != IdentityFor(old, before) {
		return wanError("RENEW", ns.ErrRecovery)
	}
	if err := l.verify(ctx, w.Receipt); err != nil {
		return err
	}
	w.Receipt.Generation = after
	w.Receipt.IntentDigest = ns.ConfigDigest(target)
	return l.save("ACTIVE", w.Receipt)
}

// ReleaseForTransition is called after the outer WAL is durable and the
// affected routing service is quiesced. Only leases from a recorded side of
// that transaction may be unwound, including a partially applied target.
// A different boot resets volatile sysctls. Retire the known old-boot record
// without writing its saved values into the new kernel.
func (l *SysctlLease) ReleaseForTransition(ctx context.Context, allowed ...LeaseIdentity) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	w, exists, err := l.load()
	if err != nil || !exists {
		return err
	}
	if !slices.Contains(allowed, w.Receipt.identity()) {
		return wanError("RESTORE", ns.ErrConflict)
	}
	boot, err := l.opts.BootID()
	if err != nil || !bootIDPattern.MatchString(boot) {
		return wanError("RESTORE", ns.ErrRecovery)
	}
	if boot != w.Receipt.BootID {
		return removeLeaseJournal(l.opts.JournalPath)
	}
	return l.restore(ctx, w.Receipt)
}
