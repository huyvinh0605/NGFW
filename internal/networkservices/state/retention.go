package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

// ReclaimImmutable prunes unreferenced content-addressed artifacts under one
// store. Callers serialize it with activation and supply every durable root.
// Unknown files are outside its ownership, even when they count toward capacity.
func (s *ArtifactStore) ReclaimImmutable(retain []ns.ArtifactRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) && len(retain) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	if len(files) < 96 {
		return nil
	}
	if err := CheckPrivateTree(s.Root, false); err != nil {
		return err
	}
	kept := make(map[string]bool, len(retain))
	for _, ref := range retain {
		if _, err := s.Read(ref); err != nil {
			return err
		}
		kept[ref.RelativePath] = true
	}
	// Validate candidates before committing any deletion.
	var retired []string
	for _, file := range files {
		name := file.Name()
		if !artifactPath.MatchString(name) || kept[name] {
			continue
		}
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || !safeFileMode(info) || !safeOwner(info, false) {
			return errors.New("M5_RESOURCE_CONFLICT: unsafe artifact during retention")
		}
		raw, err := ReadPrivate(filepath.Join(s.Root, name), MaxArtifactBytes, false)
		if err != nil || Digest(raw) != name[:64] {
			return errors.New("M5_RESOURCE_CONFLICT: unverified artifact during retention")
		}
		retired = append(retired, name)
	}
	for _, name := range retired {
		if err := os.Remove(filepath.Join(s.Root, name)); err != nil {
			return err
		}
	}
	if len(retired) != 0 {
		return syncDirectory(s.Root)
	}
	return nil
}

type RetentionStore struct {
	Store      *ArtifactStore
	Manifest   string
	Subsystems []string
}

// ReclaimAcceptedArtifacts retains the exact accepted and in-flight roots
// plus the daemon's active snapshot, which can contain live-only artifacts.
func ReclaimAcceptedArtifacts(wal, accepted *Journal, stores []RetentionStore) error {
	refs := map[string][]ns.ArtifactRef{}
	var add func(ActivationRecord)
	add = func(r ActivationRecord) {
		for _, p := range append(append([]ns.Prepared{}, r.Prepared...), r.GuardClosed, r.GuardTarget) {
			refs[p.Subsystem] = append(refs[p.Subsystem], p.Artifacts...)
		}
		for _, s := range append(append([]ns.Snapshot{}, r.Previous...), r.GuardPrevious) {
			refs[s.Subsystem] = append(refs[s.Subsystem], s.Artifacts...)
		}
		if r.PreviousPublished != nil {
			add(*r.PreviousPublished)
		}
	}
	for _, j := range []*Journal{wal, accepted} {
		r, found, err := j.Load()
		if err != nil {
			return err
		}
		if found {
			add(r)
		}
	}
	for _, scope := range stores {
		var keep []ns.ArtifactRef
		for _, name := range scope.Subsystems {
			keep = append(keep, refs[name]...)
		}
		if scope.Manifest != "" {
			raw, err := ReadPrivate(filepath.Join(scope.Store.Root, scope.Manifest), 64<<10, false)
			if err == nil {
				var active ns.Snapshot
				if json.Unmarshal(raw, &active) != nil || len(scope.Subsystems) == 0 ||
					active.Subsystem != scope.Subsystems[0] || !validAdapterRefs(active.Digest, active.Artifacts) {
					return errors.New("M5_RECOVERY_REQUIRED: invalid active artifact roots")
				}
				digest := active.Digest
				active.Digest = ""
				sealed, err := json.Marshal(active)
				if err != nil || Digest(sealed) != digest {
					return errors.New("M5_RECOVERY_REQUIRED: active artifact digest mismatch")
				}
				keep = append(keep, active.Artifacts...)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := scope.Store.ReclaimImmutable(keep); err != nil {
			return err
		}
	}
	return nil
}
