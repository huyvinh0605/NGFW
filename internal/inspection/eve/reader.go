package eve

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/inspection"
)

type Reader struct {
	Path            string
	Source          inspection.SourcePosition
	Files           FileSource
	Checkpoints     CheckpointStore
	LineBytes       int
	NormalizedBytes int
	PollInterval    time.Duration
	StartAtEnd      bool
	DiscoverySIDs   map[uint32]struct{}
	// EpochPath is a root-owned deployment-selected file written atomically by
	// the sensor launcher on every process start. It is never derived from EVE.
	EpochPath string
	mu        sync.RWMutex
	health    inspection.SourceHealth
	parsed    atomic.Uint64
	invalid   atomic.Uint64
	ignored   atomic.Uint64
	oversize  atomic.Uint64
	queueDrop atomic.Uint64
	readerGap atomic.Uint64
	active    atomic.Bool
}

func NewReader(path string, source inspection.SourcePosition, checkpoint CheckpointStore) *Reader {
	return &Reader{Path: path, Source: source, Files: OSFileSource{}, Checkpoints: checkpoint, LineBytes: MaxDefaultLineBytes, NormalizedBytes: MaxNormalizedBytes, PollInterval: 200 * time.Millisecond, health: inspection.SourceHealth{SensorID: source.SensorID, SensorEnabled: true, SensorEpoch: source.SensorEpoch, ConfigHash: source.SensorConfigHash, RulesetID: source.RulesetID, Mode: source.Mode, State: "STARTING"}}
}

func (r *Reader) Snapshot() inspection.SourceHealth {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := r.health
	result.SensorEpoch = r.Source.SensorEpoch
	result.ReaderActive = r.active.Load()
	result.ReaderStats = map[string]uint64{"parsed": r.parsed.Load(), "invalid": r.invalid.Load(), "ignored": r.ignored.Load(), "oversize": r.oversize.Load(), "queue_dropped": r.queueDrop.Load(), "reader_gap": r.readerGap.Load()}
	return result
}
func (r *Reader) sourcePosition() inspection.SourcePosition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Source
}
func (r *Reader) setSensorEpoch(epoch string) {
	r.mu.Lock()
	r.Source.SensorEpoch = epoch
	r.health.SensorEpoch = epoch
	r.mu.Unlock()
}
func (r *Reader) setHealth(state, reason string, read *time.Time) {
	r.mu.Lock()
	r.health.State, r.health.Reason = state, reason
	if read != nil {
		value := *read
		r.health.LastRead = &value
	}
	r.mu.Unlock()
}

func (r *Reader) Run(ctx context.Context, sink inspection.ObservationSink) error {
	if !r.active.CompareAndSwap(false, true) {
		return errors.New("EVE reader is already running")
	}
	defer r.active.Store(false)
	if r.Files == nil {
		r.Files = OSFileSource{}
	}
	if r.LineBytes <= 0 {
		r.LineBytes = MaxDefaultLineBytes
	}
	if r.NormalizedBytes <= 0 {
		r.NormalizedBytes = MaxNormalizedBytes
	}
	if r.PollInterval <= 0 {
		r.PollInterval = 200 * time.Millisecond
	}
	checkpoint := Checkpoint{}
	if r.Checkpoints != nil {
		loaded, err := r.Checkpoints.Load()
		if err != nil {
			r.setHealth("DEGRADED", "checkpoint load failed: "+err.Error(), nil)
		} else {
			checkpoint = loaded
		}
	}
	var current OpenedFile
	var generation string
	var offset int64
	defer func() {
		if current != nil {
			_ = current.Close()
		}
	}()
	ticker := time.NewTicker(r.PollInterval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		if epoch, epochErr := readSensorEpoch(r.EpochPath); epochErr != nil {
			r.setHealth("DEGRADED", "sensor epoch unavailable: "+epochErr.Error(), nil)
		} else if epoch != "" && epoch != r.sourcePosition().SensorEpoch {
			// Drain the renamed old file using its original epoch before changing
			// event identity. The launcher rotates EVE before publishing a new
			// epoch, so records from separate sensor processes never share IDs.
			if current != nil {
				if oldInfo, statErr := current.Stat(); statErr == nil {
					_, _ = r.consumeAvailable(current, generation, &offset, oldInfo.Size(), sink)
				}
				_ = current.Close()
				current = nil
			}
			r.setSensorEpoch(epoch)
			// The manifest retains its install epoch while the launcher
			// publishes a live epoch. After engine restart, a durable checkpoint
			// already bound to that live epoch must survive this initialization.
			if checkpoint.SensorEpoch != epoch {
				checkpoint = Checkpoint{}
			}
			generation, offset = "", 0
			r.setHealth("STARTING", "sensor epoch changed; resynchronizing EVE", nil)
		}
		info, err := r.Files.Stat(r.Path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				r.setHealth("UNAVAILABLE", err.Error(), nil)
			} else {
				r.setHealth("UNAVAILABLE", "EVE file unavailable", nil)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				continue
			}
		}
		observedGeneration := r.Files.Generation(info)
		if current != nil && generation != observedGeneration {
			// A rename can be followed by final writes through the old file
			// descriptor. Drain complete records before switching to the new inode.
			if oldInfo, statErr := current.Stat(); statErr == nil {
				_, _ = r.consumeAvailable(current, generation, &offset, oldInfo.Size(), sink)
			}
			_ = current.Close()
			current = nil
			generation, offset = "", 0
		}
		if current == nil || info.Size() < offset {
			if current != nil && info.Size() < offset {
				r.readerGap.Add(1)
			}
			if current != nil {
				_ = current.Close()
			}
			current, err = r.Files.Open(r.Path)
			if err != nil {
				r.setHealth("UNAVAILABLE", err.Error(), nil)
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
					continue
				}
			}
			// The path may have rotated between Stat and Open. Attribute bytes
			// to the inode actually opened, and re-read the launcher's epoch
			// after Open. It publishes the new epoch before creating new EVE;
			// an earlier epoch read in this loop can therefore be stale.
			openedInfo, statErr := current.Stat()
			if statErr != nil {
				_ = current.Close()
				current = nil
				r.setHealth("DEGRADED", "opened EVE stat failed: "+statErr.Error(), nil)
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
				}
				continue
			}
			if r.EpochPath != "" {
				openedEpoch, epochErr := readSensorEpoch(r.EpochPath)
				if epochErr != nil || openedEpoch != r.sourcePosition().SensorEpoch {
					_ = current.Close()
					current = nil
					generation, offset = "", 0
					if epochErr != nil {
						r.setHealth("DEGRADED", "sensor epoch unavailable: "+epochErr.Error(), nil)
						select {
						case <-ctx.Done():
							return nil
						case <-ticker.C:
						}
					} // A changed valid epoch is handled at the top of the next loop.
					continue
				}
			}
			info = openedInfo
			generation = r.Files.Generation(info)
			offset = 0
			if checkpoint.FileGeneration == generation && checkpoint.SensorEpoch == r.sourcePosition().SensorEpoch && checkpoint.Offset <= info.Size() {
				offset = checkpoint.Offset
			} else if r.StartAtEnd && checkpoint.FileGeneration == "" {
				offset = info.Size()
			}
		}
		progressed, _ := r.consumeAvailable(current, generation, &offset, info.Size(), sink)
		if !progressed {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
			}
		}
	}
}

func (r *Reader) consumeAvailable(current OpenedFile, generation string, offset *int64, size int64, sink inspection.ObservationSink) (bool, error) {
	if *offset >= size {
		return false, nil
	}
	if _, err := current.Seek(*offset, io.SeekStart); err != nil {
		r.setHealth("DEGRADED", err.Error(), nil)
		return false, err
	}
	reader := bufio.NewReaderSize(current, 4096)
	progressed := false
	for *offset < size {
		start := *offset
		line, end, tooLarge, complete, readErr := readCompleteLine(reader, start, r.LineBytes)
		if readErr != nil {
			r.setHealth("DEGRADED", readErr.Error(), nil)
			return progressed, readErr
		}
		if !complete {
			break
		}
		*offset = end
		progressed = true
		position := r.sourcePosition()
		position.FileGeneration = generation
		position.ByteStart = start
		position.ByteEnd = end
		if tooLarge {
			r.oversize.Add(1)
			r.setHealth("DEGRADED", inspection.ErrEVETooLarge.Error(), nil)
		} else if obs, parseErr := ParseLineWithLimit(line, position, r.NormalizedBytes); parseErr != nil {
			if errors.Is(parseErr, inspection.ErrEVETooLarge) {
				r.oversize.Add(1)
				r.setHealth("DEGRADED", parseErr.Error(), nil)
			} else if errors.Is(parseErr, inspection.ErrEVEUnknownType) {
				r.ignored.Add(1)
			} else {
				r.invalid.Add(1)
				r.setHealth("DEGRADED", parseErr.Error(), nil)
			}
		} else {
			r.parsed.Add(1)
			if obs.Alert != nil {
				if _, ok := r.DiscoverySIDs[obs.Alert.SignatureID]; ok {
					obs.Alert.InternalDiscovery = true
					obs.Kind = "discovery"
				}
			}
			if !sink.TrySubmit(obs) {
				r.queueDrop.Add(1)
				r.setHealth("DEGRADED", "observation queue full", nil)
			} else {
				now := time.Now().UTC()
				r.setHealth("HEALTHY", "", &now)
			}
		}
		if r.Checkpoints != nil {
			if saveErr := r.Checkpoints.Save(Checkpoint{FileGeneration: generation, Offset: *offset, SensorEpoch: r.sourcePosition().SensorEpoch}); saveErr != nil {
				r.setHealth("DEGRADED", "checkpoint save failed: "+saveErr.Error(), nil)
			}
		}
	}
	return progressed, nil
}

func readSensorEpoch(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 257))
	if err != nil {
		return "", err
	}
	if len(data) > 256 {
		return "", errors.New("epoch file exceeds 256 bytes")
	}
	epoch := strings.TrimSpace(string(data))
	if epoch == "" || strings.ContainsAny(epoch, " \t\r\n/\\") {
		return "", errors.New("epoch file is empty or invalid")
	}
	return epoch, nil
}

func readCompleteLine(reader *bufio.Reader, start int64, max int) ([]byte, int64, bool, bool, error) {
	offset := start
	var collected []byte
	tooLarge := false
	for {
		fragment, readErr := reader.ReadSlice('\n')
		offset += int64(len(fragment))
		if !tooLarge {
			switch {
			case len(fragment) > max-len(collected):
				tooLarge = true
				collected = nil
			case readErr == nil && len(collected) == 0:
				// The caller parses this view before reading the next record.
				collected = fragment
			default:
				collected = append(collected, fragment...)
			}
		}
		if readErr == nil {
			if len(collected) > 0 && collected[len(collected)-1] == '\n' {
				collected = collected[:len(collected)-1]
			}
			if len(collected) > 0 && collected[len(collected)-1] == '\r' {
				collected = collected[:len(collected)-1]
			}
			return collected, offset, tooLarge, true, nil
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(readErr, io.EOF) {
			return nil, start, false, false, nil
		}
		return nil, offset, tooLarge, false, readErr
	}
}
