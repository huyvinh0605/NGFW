package wan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
	ns "github.com/kltngfw/ngfw/internal/networkservices"
	"github.com/kltngfw/ngfw/internal/networkservices/resources"
	"github.com/kltngfw/ngfw/internal/networkservices/state"
)

const hashKey = "net/ipv4/fib_multipath_hash_policy"
const allFilterKey = "net/ipv4/conf/all/rp_filter"

var deviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// SysctlAccess is intentionally smaller than a command runner. The production
// implementation accepts only the hash key and individual rp_filter files.
type SysctlAccess interface {
	Read(context.Context, string) (string, error)
	Write(context.Context, string, string) error
}

type SysctlLeaseRecord struct {
	Key     string `json:"key"`
	Before  string `json:"before"`
	Applied string `json:"applied"`
	// Link identity is recorded as well as the name: a removed/replaced device
	// must not inherit a previous device's restoration authority.
	InterfaceID string `json:"interface_id,omitempty"`
	Device      string `json:"device,omitempty"`
	MAC         string `json:"mac,omitempty"`
	Kind        string `json:"kind,omitempty"`
	IfIndex     int    `json:"ifindex,omitempty"`
	ParentIndex int    `json:"parent_index,omitempty"`
}

type LeaseReceipt struct {
	Schema       uint16              `json:"schema"`
	BootID       string              `json:"boot_id"`
	Generation   ns.Generation       `json:"generation"`
	IntentDigest string              `json:"intent_digest"`
	AllRPFilter  string              `json:"all_rp_filter"`
	Entries      []SysctlLeaseRecord `json:"entries"`
}

type leaseWAL struct {
	Phase   string       `json:"phase"`
	Receipt LeaseReceipt `json:"receipt"`
	Digest  string       `json:"digest"`
}

type LeaseOptions struct {
	JournalPath string
	Access      SysctlAccess
	Kernel      resources.KernelObserver
	BootID      func() (string, error)
	Clock       ns.Clock
}

// SysctlLease is a standalone adapter. It is not installed or invoked by merely
// constructing it. The outer activation coordinator still owns feature order.
type SysctlLease struct {
	mu       sync.Mutex
	opts     LeaseOptions
	prepared map[string]int64
}

func NewSysctlLease(o LeaseOptions) (*SysctlLease, error) {
	if !filepath.IsAbs(o.JournalPath) || o.Access == nil || o.Kernel == nil || o.BootID == nil {
		return nil, wanError("CONSTRUCT", ns.ErrValidation)
	}
	if o.Clock == nil {
		o.Clock = ns.SystemClock{}
	}
	return &SysctlLease{opts: o, prepared: map[string]int64{}}, nil
}

func wanError(phase, code string) error {
	return &ns.AdapterError{Subsystem: "wan", Phase: phase, Code: code}
}

func receiptDigest(r LeaseReceipt) string {
	raw, _ := json.Marshal(r)
	return state.Digest(raw)
}

func filterKey(device string) string { return "net/ipv4/conf/" + device + "/rp_filter" }

func validSysctlKey(key string, write bool) bool {
	if key == hashKey || (!write && key == allFilterKey) {
		return true
	}
	s := strings.TrimPrefix(key, "net/ipv4/conf/")
	device, ok := strings.CutSuffix(s, "/rp_filter")
	return ok && key == filterKey(device) && deviceName.MatchString(device) && device != "all" && device != "default" && device != "lo"
}

func validSysctlValue(key, v string) bool {
	return v == "0" || v == "1" || v == "2" || (key == hashKey && v == "3")
}

func (l *SysctlLease) read(ctx context.Context, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if e := ctx.Err(); e != nil {
		return "", e
	}
	v, e := l.opts.Access.Read(ctx, key)
	if e != nil {
		return "", e
	}
	if !validSysctlValue(key, v) {
		return "", wanError("OBSERVE", ns.ErrUnsupported)
	}
	return v, ctx.Err()
}

// Prepare observes the baseline but performs no sysctl or journal writes.
// Reconfiguration of an existing lease is deliberately fenced until the outer
// transaction can preserve both generations; release/restore is explicit.
func (l *SysctlLease) Prepare(ctx context.Context, c domain.Config, g ns.Generation) (LeaseReceipt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := LeaseReceipt{Schema: 1, Generation: g, Entries: []SysctlLeaseRecord{}}
	// Snapshot nested references before any observer callbacks.
	raw, e := json.Marshal(c)
	if e != nil {
		return r, e
	}
	var frozen domain.Config
	if e := json.Unmarshal(raw, &frozen); e != nil {
		return r, e
	}
	c = frozen
	if g == 0 || len(config.ValidateNetworkServices(c)) != 0 {
		return r, wanError("PREPARE", ns.ErrValidation)
	}
	if !ECMPSelected(c) {
		return r, nil
	}
	if _, exists, e := l.load(); e != nil || exists {
		if e != nil {
			return r, e
		}
		return r, wanError("PREPARE", ns.ErrRecovery)
	}
	r.IntentDigest = state.Digest(raw)
	r.BootID, e = l.opts.BootID()
	if e != nil || !bootIDPattern.MatchString(r.BootID) {
		return r, wanError("PREPARE", ns.ErrUnsupported)
	}
	snapshot, e := l.observeKernel(ctx)
	if e != nil {
		return r, e
	}
	byID := map[string]domain.Interface{}
	protected := map[string]bool{}
	for _, i := range c.Interfaces {
		byID[i.ID] = i
		if i.Mode == domain.InterfaceManagement || strings.EqualFold(i.ZoneID, "mgmt") {
			protected[i.SystemName] = true
		}
	}
	byName := map[string]resources.Link{}
	for _, link := range snapshot.Links {
		if _, exists := byName[link.Name]; exists {
			return r, wanError("PREPARE", ns.ErrConflict)
		}
		byName[link.Name] = link
	}
	r.AllRPFilter, e = l.read(ctx, allFilterKey)
	if e != nil {
		return r, e
	}
	before, e := l.read(ctx, hashKey)
	if e != nil {
		return r, e
	}
	r.Entries = append(r.Entries, SysctlLeaseRecord{Key: hashKey, Before: before, Applied: "1"})
	for _, path := range c.NetworkServices.WAN.Paths {
		i, ok := byID[path.InterfaceID]
		link, exists := byName[i.SystemName]
		if !ok || !exists || !i.AdminState || protected[i.SystemName] || !deviceName.MatchString(i.SystemName) || !validSysctlKey(filterKey(i.SystemName), true) || link.Index <= 0 || link.MasterIndex != 0 || link.Master != "" {
			return r, wanError("PREPARE", ns.ErrConflict)
		}
		key := filterKey(i.SystemName)
		before, e := l.read(ctx, key)
		if e != nil {
			return r, e
		}
		r.Entries = append(r.Entries, SysctlLeaseRecord{Key: key, Before: before, Applied: "2", InterfaceID: i.ID, Device: link.Name, MAC: link.MAC, Kind: link.Kind, IfIndex: link.Index, ParentIndex: link.ParentIndex})
	}
	sort.Slice(r.Entries[1:], func(i, j int) bool { return r.Entries[1+i].Key < r.Entries[1+j].Key })
	if e := validateReceipt(r); e != nil {
		return r, e
	}
	now := l.opts.Clock.BoottimeNS()
	if now < 0 {
		return r, wanError("PREPARE", ns.ErrUnavailable)
	}
	for digest, expiry := range l.prepared {
		if now >= expiry {
			delete(l.prepared, digest)
		}
	}
	if len(l.prepared) >= 8 {
		return r, wanError("PREPARE", ns.ErrConflict)
	}
	l.prepared[receiptDigest(r)] = now + int64(5*time.Minute)
	r.Entries = slices.Clone(r.Entries)
	return r, nil
}

func validateReceipt(r LeaseReceipt) error {
	if r.Schema != 1 || r.Generation == 0 || !bootIDPattern.MatchString(r.BootID) || len(r.IntentDigest) != 64 || strings.Trim(r.IntentDigest, "0123456789abcdef") != "" || !validSysctlValue(allFilterKey, r.AllRPFilter) || len(r.Entries) < 3 || len(r.Entries) > 5 {
		return wanError("LEASE", ns.ErrRecovery)
	}
	seen, ids, indices := map[string]bool{}, map[string]bool{}, map[int]bool{}
	for j, x := range r.Entries {
		if !validSysctlKey(x.Key, true) || seen[x.Key] || !validSysctlValue(x.Key, x.Before) {
			return wanError("LEASE", ns.ErrRecovery)
		}
		seen[x.Key] = true
		if j == 0 {
			if x.Key != hashKey || x.Applied != "1" || x.Device != "" || x.IfIndex != 0 || x.InterfaceID != "" || x.MAC != "" || x.Kind != "" || x.ParentIndex != 0 {
				return wanError("LEASE", ns.ErrRecovery)
			}
		} else {
			if x.Key != filterKey(x.Device) || x.Applied != "2" || x.IfIndex <= 0 || x.InterfaceID == "" || ids[x.InterfaceID] || indices[x.IfIndex] || (j > 1 && r.Entries[j-1].Key >= x.Key) {
				return wanError("LEASE", ns.ErrRecovery)
			}
			ids[x.InterfaceID], indices[x.IfIndex] = true, true
		}
	}
	return nil
}

func (l *SysctlLease) checkEnvironment(ctx context.Context, r LeaseReceipt) error {
	boot, e := l.opts.BootID()
	if e != nil || boot != r.BootID {
		return wanError("VERIFY", ns.ErrRecovery)
	}
	all, e := l.read(ctx, allFilterKey)
	if e != nil {
		return e
	}
	if all != r.AllRPFilter {
		return wanError("VERIFY", ns.ErrConflict)
	}
	s, e := l.observeKernel(ctx)
	if e != nil {
		return e
	}
	for _, x := range r.Entries[1:] {
		found := false
		for _, link := range s.Links {
			if link.Name == x.Device && link.Index == x.IfIndex && link.MAC == x.MAC && link.Kind == x.Kind && link.ParentIndex == x.ParentIndex && link.MasterIndex == 0 && link.Master == "" {
				found = true
			}
		}
		if !found {
			return wanError("VERIFY", ns.ErrConflict)
		}
	}
	return ctx.Err()
}

func (l *SysctlLease) save(phase string, r LeaseReceipt) error {
	raw, e := json.Marshal(leaseWAL{Phase: phase, Receipt: r, Digest: receiptDigest(r)})
	if e != nil {
		return e
	}
	return state.AtomicPrivate(l.opts.JournalPath, raw)
}

func (l *SysctlLease) load() (leaseWAL, bool, error) {
	var w leaseWAL
	if _, e := os.Lstat(l.opts.JournalPath); errors.Is(e, os.ErrNotExist) {
		return w, false, nil
	} else if e != nil {
		return w, true, e
	}
	raw, e := state.ReadPrivate(l.opts.JournalPath, 16384, false)
	if e != nil {
		return w, true, e
	}
	if json.Unmarshal(raw, &w) != nil || w.Digest != receiptDigest(w.Receipt) || (w.Phase != "APPLYING" && w.Phase != "ACTIVE" && w.Phase != "RESTORING") || validateReceipt(w.Receipt) != nil {
		return w, true, wanError("RECOVER", ns.ErrRecovery)
	}
	return w, true, nil
}

// Apply fsyncs the complete original values before the first sysctl write.
// A failed/partial apply retains the journal for explicit reverse restoration.
func (l *SysctlLease) Apply(ctx context.Context, r LeaseReceipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Entries = slices.Clone(r.Entries)
	if len(r.Entries) == 0 {
		return ctx.Err()
	}
	if e := validateReceipt(r); e != nil {
		return e
	}
	w, exists, e := l.load()
	if e != nil {
		return e
	}
	if exists {
		if w.Phase == "ACTIVE" && w.Digest == receiptDigest(r) {
			return l.verify(ctx, r)
		}
		return wanError("APPLY", ns.ErrRecovery)
	}
	now := l.opts.Clock.BoottimeNS()
	if expiry, ok := l.prepared[receiptDigest(r)]; !ok || now < 0 || now >= expiry {
		return wanError("APPLY", ns.ErrConflict)
	}
	if e := l.checkEnvironment(ctx, r); e != nil {
		return e
	}
	for _, x := range r.Entries {
		v, e := l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Before {
			return wanError("APPLY", ns.ErrConflict)
		}
	}
	if e := l.save("APPLYING", r); e != nil {
		return e
	}
	delete(l.prepared, receiptDigest(r))
	for _, x := range r.Entries {
		if e := l.checkEnvironment(ctx, r); e != nil {
			return e
		}
		v, e := l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Before {
			return wanError("APPLY", ns.ErrConflict)
		}
		if v != x.Applied {
			if e := l.write(ctx, x.Key, x.Applied); e != nil {
				return e
			}
		}
		v, e = l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Applied {
			return wanError("APPLY", "M5_VERIFY_FAILED")
		}
	}
	if e := l.verify(ctx, r); e != nil {
		return e
	}
	return l.save("ACTIVE", r)
}

// Verify is an observation of the exact durable active lease, not an activation.
func (l *SysctlLease) Verify(ctx context.Context, r LeaseReceipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, exists, e := l.load()
	if e != nil {
		return e
	}
	if !exists || w.Phase != "ACTIVE" || w.Digest != receiptDigest(r) {
		return wanError("VERIFY", ns.ErrRecovery)
	}
	return l.verify(ctx, w.Receipt)
}

func (l *SysctlLease) verify(ctx context.Context, r LeaseReceipt) error {
	if e := l.checkEnvironment(ctx, r); e != nil {
		return e
	}
	for _, x := range r.Entries {
		v, e := l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Applied {
			return wanError("VERIFY", ns.ErrConflict)
		}
	}
	return ctx.Err()
}

// Restore accepts only the exact durable receipt. It checks every value before
// any write, so unrelated operator drift is never silently overwritten.
func (l *SysctlLease) Restore(ctx context.Context, r LeaseReceipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(r.Entries) == 0 {
		return ctx.Err()
	}
	w, exists, e := l.load()
	if e != nil {
		return e
	}
	if !exists {
		return wanError("RESTORE", ns.ErrRecovery)
	}
	if w.Digest != receiptDigest(r) {
		return wanError("RESTORE", ns.ErrConflict)
	}
	return l.restore(ctx, w.Receipt)
}

func (l *SysctlLease) restore(ctx context.Context, r LeaseReceipt) error {
	if e := l.checkEnvironment(ctx, r); e != nil {
		return e
	}
	for _, x := range r.Entries {
		v, e := l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Before && v != x.Applied {
			return wanError("RESTORE", ns.ErrConflict)
		}
	}
	if e := l.save("RESTORING", r); e != nil {
		return e
	}
	for j := len(r.Entries) - 1; j >= 0; j-- {
		x := r.Entries[j]
		if e := l.checkEnvironment(ctx, r); e != nil {
			return e
		}
		v, e := l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v == x.Before {
			continue
		}
		if v != x.Applied {
			return wanError("RESTORE", ns.ErrConflict)
		}
		if e := l.write(ctx, x.Key, x.Before); e != nil {
			return e
		}
		v, e = l.read(ctx, x.Key)
		if e != nil {
			return e
		}
		if v != x.Before {
			return wanError("RESTORE", "M5_VERIFY_FAILED")
		}
	}
	return removeLeaseJournal(l.opts.JournalPath)
}

func (l *SysctlLease) write(ctx context.Context, key, value string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := l.opts.Access.Write(ctx, key, value); e != nil {
		return e
	}
	return ctx.Err()
}

func (l *SysctlLease) observeKernel(ctx context.Context) (resources.KernelSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s, e := l.opts.Kernel.Observe(ctx)
	if e != nil {
		return s, e
	}
	return s, ctx.Err()
}

// Recover restores a partially applied lease from its private journal. A journal
// from another boot is fenced, since its link indices no longer prove ownership.
func (l *SysctlLease) Recover(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, exists, e := l.load()
	if e != nil || !exists {
		return e
	}
	return l.restore(ctx, w.Receipt)
}
