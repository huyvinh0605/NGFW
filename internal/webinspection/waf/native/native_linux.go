//go:build linux && cgo && modsecurity

package native

/*
#cgo pkg-config: modsecurity
#cgo CXXFLAGS: -std=c++17
#cgo LDFLAGS: -lstdc++ -ldl
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// Handle is worker-local and serializes Inspect/Close. No Go goroutine races
// Close against native execution. The parent kills/reaps the worker on timeout.
type Handle struct {
	mu     sync.Mutex
	ptr    *C.wi_handle
	config Config
}

func PrepareAudit() bool { return C.wi_prepare_audit() != 0 }

func Load(c Config) (*Handle, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	fingerprint, err := LibraryFingerprint()
	if err != nil || fingerprint != c.LibraryDigest {
		return nil, ErrLoad
	}
	path := C.CString(c.RulesFile)
	defer C.free(unsafe.Pointer(path))
	var ptr *C.wi_handle
	if C.wi_load(path, C.size_t(c.Limits.DecodedBytes), &ptr) != C.WI_OK || ptr == nil {
		return nil, ErrLoad
	}
	return &Handle{ptr: ptr, config: c}, nil
}

// LibraryFingerprint hashes the DSO that actually supplies the linked API,
// not a caller-selected filename. The supervisor pins this digest at prepare.
func LibraryFingerprint() (string, error) {
	path := C.wi_library_path()
	if path == nil {
		return "", ErrLoad
	}
	defer C.free(unsafe.Pointer(path))
	name, err := filepath.EvalSymlinks(C.GoString(path))
	if err != nil || !filepath.IsAbs(name) {
		return "", ErrLoad
	}
	f, err := os.Open(name)
	if err != nil {
		return "", ErrLoad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 {
		return "", ErrLoad
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, 128<<20+1))
	if err != nil || n != info.Size() {
		return "", ErrLoad
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (h *Handle) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ptr != nil {
		C.wi_close(h.ptr)
		h.ptr = nil
	}
	return nil
}

func (h *Handle) Inspect(job waf.WorkerJob) (waf.NativeResult, error) {
	if h == nil {
		return waf.NativeResult{}, ErrInspect
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ptr == nil || job.Header.Binding.RulesDigest != h.config.RulesDigest || job.Header.Binding.ProfileDigest != h.config.ProfileDigest || waf.ValidateWorkerJob(job, h.config.Limits) != nil {
		return waf.NativeResult{}, ErrInspect
	}
	started := time.Now()
	// All strings/arrays referenced from C memory contain C pointers. The body
	// is borrowed Go bytes for this call only; the shim retains no Go pointer.
	type allocation struct {
		ptr    unsafe.Pointer
		length int
	}
	var owned []allocation
	defer func() {
		for _, p := range owned {
			clear(unsafe.Slice((*byte)(p.ptr), p.length))
			C.free(p.ptr)
		}
	}()
	str := func(s string) *C.char {
		p := C.CString(s)
		owned = append(owned, allocation{unsafe.Pointer(p), len(s)})
		return p
	}
	count := len(job.Header.Head.Headers)
	var headers *C.wi_header
	if count > 0 {
		allocation := C.calloc(C.size_t(count), C.size_t(C.sizeof_wi_header))
		if allocation == nil {
			return waf.NativeResult{}, ErrInspect
		}
		defer C.free(allocation)
		headers = (*C.wi_header)(allocation)
		items := unsafe.Slice(headers, count)
		for i, v := range job.Header.Head.Headers {
			items[i].name = (*C.uchar)(unsafe.Pointer(str(v.Name)))
			items[i].name_len = C.size_t(len(v.Name))
			items[i].value = (*C.uchar)(unsafe.Pointer(str(v.Value)))
			items[i].value_len = C.size_t(len(v.Value))
		}
	}
	var data *C.uchar
	if len(job.Body) > 0 {
		data = (*C.uchar)(unsafe.Pointer(&job.Body[0]))
	}
	var facts C.wi_result
	code := C.wi_inspect(h.ptr, str(job.Header.Binding.RequestID), str(job.Header.ClientIP), C.int(job.Header.ClientPort), str(job.Header.ServerIP), C.int(job.Header.ServerPort), str(job.Header.Head.Target), str(job.Header.Head.Method), str(strings.TrimPrefix(job.Header.Head.Version, "HTTP/")), headers, C.size_t(count), data, C.size_t(len(job.Body)), &facts)
	if code != C.WI_OK || facts.match_count > 64 || facts.phases > 2 {
		return waf.NativeResult{}, ErrInspect
	}
	errors := map[uint32]string{C.WI_OK: "NONE", C.WI_NATIVE_ERROR: "NATIVE_ERROR", C.WI_BODY_PARSE_ERROR: "BODY_PARSE_ERROR", C.WI_BODY_LIMIT: "BODY_LIMIT"}
	errorCode, ok := errors[uint32(facts.error)]
	if !ok {
		return waf.NativeResult{}, ErrInspect
	}
	out := waf.NativeResult{Binding: job.Header.Binding, Completed: errorCode == "NONE", BodyComplete: true, ProcessorError: errorCode, Intervention: facts.intervention != 0, Matches: waf.NativeMatches{}, PhasesRun: waf.PhaseList{}, TruncatedMatches: uint32(facts.truncated)}
	for i := uint8(1); i <= uint8(facts.phases); i++ {
		out.PhasesRun = append(out.PhasesRun, i)
	}
	if out.Intervention {
		s := uint16(facts.status)
		out.InterventionStatus = &s
	}
	if facts.score_present != 0 {
		score := uint32(facts.score)
		out.AnomalyScore = &score
		out.ScoreSource = "TX.blocking_inbound_anomaly_score"
	}
	for _, v := range facts.matches[:int(facts.match_count)] {
		out.Matches = append(out.Matches, waf.NativeMatch{RuleID: uint64(v.id), Phase: uint8(v.phase), Severity: uint8(v.severity)})
	}
	duration := time.Since(started) / time.Millisecond
	if duration > 30000 {
		return waf.NativeResult{}, ErrInspect
	}
	out.DurationMS = uint32(duration)
	if _, err := waf.SanitizeNativeResult(out, job.Header.Binding); err != nil {
		return waf.NativeResult{}, err
	}
	return out, nil
}
