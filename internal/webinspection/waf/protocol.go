package waf

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
)

var ErrProtocol = errors.New("WEB_WORKER_PROTOCOL_INVALID")

type WorkerLimits struct{ HeaderBytes, URLBytes, DecodedBytes int }

func (l WorkerLimits) headerCap() (int, error) {
	if l.HeaderBytes < 1 || l.HeaderBytes > 64<<10 || l.URLBytes < 1 || l.URLBytes > 16<<10 || l.DecodedBytes < 1 || l.DecodedBytes > 4<<20 {
		return 0, ErrProtocol
	}
	// Worst-case JSON escaping plus field names, fixed binding and header pairs.
	return 6*(l.HeaderBytes+l.URLBytes+1024) + 16384, nil
}

type WorkerHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func boundedList[T any](raw []byte, maximum int) ([]T, error) {
	values, err := gateipc.DecodeWebArray[T](raw, maximum)
	if err != nil {
		return nil, ErrProtocol
	}
	return values, nil
}

type WorkerHeaders []WorkerHeader

func (h *WorkerHeaders) UnmarshalJSON(raw []byte) error {
	values, err := boundedList[WorkerHeader](raw, 256)
	if err != nil {
		return err
	}
	*h = values
	return nil
}

type NativeMatches []NativeMatch

// encoding/json treats []uint8 as base64. The protocol requires bounded phase
// numbers, not an encoded byte string or an unbounded caller-owned array.
type PhaseList []uint8

func (p PhaseList) MarshalJSON() ([]byte, error) {
	if len(p) > 2 {
		return nil, ErrEvidence
	}
	n := make([]int, len(p))
	for i, v := range p {
		if v != uint8(i+1) {
			return nil, ErrEvidence
		}
		n[i] = int(v)
	}
	return json.Marshal(n)
}
func (p *PhaseList) UnmarshalJSON(raw []byte) error {
	v, err := boundedList[uint8](raw, 2)
	if err != nil {
		return ErrEvidence
	}
	for i, n := range v {
		if n != uint8(i+1) {
			return ErrEvidence
		}
	}
	*p = v
	return nil
}

func (m *NativeMatches) UnmarshalJSON(raw []byte) error {
	values, err := boundedList[NativeMatch](raw, MaxMatches)
	if err != nil {
		return ErrEvidence
	}
	*m = values
	return nil
}

func (h *WorkerHeader) UnmarshalJSON(raw []byte) error {
	type plain WorkerHeader
	var v plain
	if err := gateipc.DecodeWebObjectBounded(raw, 6*(64<<10)+1024, &v, "name", "value"); err != nil {
		return ErrProtocol
	}
	*h = WorkerHeader(v)
	return nil
}

type WorkerHead struct {
	Method    string        `json:"method"`
	Scheme    string        `json:"scheme"`
	Authority string        `json:"authority"`
	Target    string        `json:"target"`
	Version   string        `json:"version"`
	Headers   WorkerHeaders `json:"headers"`
}

func (h *WorkerHead) UnmarshalJSON(raw []byte) error {
	type plain WorkerHead
	var v plain
	if err := gateipc.DecodeWebObjectBounded(raw, gateipc.HardMaxFrameBytes, &v, "method", "scheme", "authority", "target", "version", "headers"); err != nil {
		return ErrProtocol
	}
	*h = WorkerHead(v)
	return nil
}
func HeadForWorker(h body.Head) WorkerHead {
	out := WorkerHead{h.Method, h.Scheme, h.Authority, h.Target, h.Version, make([]WorkerHeader, 0, len(h.Headers))}
	for _, v := range h.Headers {
		out.Headers = append(out.Headers, WorkerHeader{v.Name, v.Value})
	}
	return out
}
func (h WorkerHead) bodyHead() body.Head {
	out := body.Head{Method: h.Method, Scheme: h.Scheme, Authority: h.Authority, Target: h.Target, Version: h.Version, Headers: make([]body.Header, 0, len(h.Headers))}
	for _, v := range h.Headers {
		out.Headers = append(out.Headers, body.Header{Name: v.Name, Value: v.Value})
	}
	return out
}

// This header crosses only the private worker socket. It contains raw URI and
// HTTP header values and must never be logged or sent to the engine/API.
type JobHeader struct {
	Version     uint16            `json:"version"`
	Binding     Binding           `json:"binding"`
	Head        WorkerHead        `json:"head"`
	Transform   string            `json:"transform"`
	ClientIP    string            `json:"client_ip"`
	ClientPort  uint16            `json:"client_port"`
	ServerIP    string            `json:"server_ip"`
	ServerPort  uint16            `json:"server_port"`
	RemainingMS uint32            `json:"remaining_ms"`
	BodyBytes   gateipc.WebUint64 `json:"body_bytes"`
}
type WorkerJob struct {
	Header JobHeader
	Body   []byte
}

func (j *WorkerJob) Close() {
	if j != nil {
		clear(j.Body)
		j.Body = nil
		j.Header = JobHeader{}
	}
}

func (h JobHeader) validate(l WorkerLimits) error {
	if _, err := l.headerCap(); err != nil {
		return err
	}
	if h.Version != 1 || h.Binding.Validate() != nil || h.BodyBytes > gateipc.WebUint64(l.DecodedBytes) || h.RemainingMS == 0 || h.RemainingMS > 10000 || h.ClientPort == 0 || h.ServerPort == 0 || len(h.Head.Target) > l.URLBytes || h.Transform != "identity-v1" && h.Transform != "gzip-single-member-v1" {
		return ErrProtocol
	}
	for _, s := range []string{h.ClientIP, h.ServerIP} {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || ip.String() != s {
			return ErrProtocol
		}
	}
	head := h.Head.bodyHead()
	if _, err := body.CanonicalHead(head); err != nil {
		return ErrProtocol
	}
	size, lengths := 0, 0
	for _, v := range h.Head.Headers {
		size += len(v.Name) + len(v.Value)
		if size > l.HeaderBytes {
			return ErrProtocol
		}
		switch strings.ToLower(v.Name) {
		case "content-encoding", "transfer-encoding", "trailer":
			return ErrProtocol
		case "content-length":
			lengths++
			if v.Value != strconv.FormatUint(uint64(h.BodyBytes), 10) {
				return ErrProtocol
			}
		}
	}
	if lengths != 1 {
		return ErrProtocol
	}
	return nil
}

// ReadWorkerJob checks both the framed header and attachment length before
// allocating the attachment. Socket deadlines belong to the worker session.
// Native memory is not released by cancelling this reader; pool ownership ends
// only after the matching process/job is known to have completed or been reaped.
func ReadWorkerJob(r io.Reader, l WorkerLimits) (job WorkerJob, err error) {
	maximum, err := l.headerCap()
	if err != nil {
		return WorkerJob{}, err
	}
	var prefix [4]byte
	if _, err = io.ReadFull(r, prefix[:]); err != nil {
		return WorkerJob{}, ErrProtocol
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > uint32(maximum) {
		return WorkerJob{}, ErrProtocol
	}
	raw := make([]byte, int(n))
	defer clear(raw)
	if _, err = io.ReadFull(r, raw); err != nil {
		return WorkerJob{}, ErrProtocol
	}
	if err = gateipc.DecodeWebObjectBounded(raw, maximum, &job.Header, "version", "binding", "head", "transform", "client_ip", "client_port", "server_ip", "server_port", "remaining_ms", "body_bytes"); err != nil {
		return WorkerJob{}, ErrProtocol
	}
	if err = job.Header.validate(l); err != nil {
		return WorkerJob{}, err
	}
	job.Body = make([]byte, int(job.Header.BodyBytes))
	ownedBody := job.Body
	defer func() {
		if err != nil {
			clear(ownedBody)
		}
	}()
	if _, err = io.ReadFull(r, job.Body); err != nil {
		return WorkerJob{}, ErrProtocol
	}
	digest, err := body.InspectionDigest(job.Header.Head.bodyHead(), job.Body, job.Header.Binding.ProfileDigest, job.Header.Transform)
	if err != nil || digest != job.Header.Binding.InspectionDigest {
		return WorkerJob{}, ErrProtocol
	}
	return job, nil
}

func writeAll(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err != nil || n != len(b) {
		return ErrProtocol
	}
	return nil
}
func WriteWorkerJob(w io.Writer, j WorkerJob, l WorkerLimits) error {
	if err := ValidateWorkerJob(j, l); err != nil {
		return err
	}
	return writeValidatedWorkerJob(w, j, l)
}

// ValidateWorkerJob is also used at the pool/native boundaries before any
// process sees bytes. It neither logs nor copies the private request body.
func ValidateWorkerJob(j WorkerJob, l WorkerLimits) error {
	if err := j.Header.validate(l); err != nil || uint64(len(j.Body)) != uint64(j.Header.BodyBytes) {
		return ErrProtocol
	}
	digest, err := body.InspectionDigest(j.Header.Head.bodyHead(), j.Body, j.Header.Binding.ProfileDigest, j.Header.Transform)
	if err != nil || digest != j.Header.Binding.InspectionDigest {
		return ErrProtocol
	}
	return nil
}
func writeValidatedWorkerJob(w io.Writer, j WorkerJob, l WorkerLimits) error {
	raw, err := json.Marshal(j.Header)
	if err != nil {
		return ErrProtocol
	}
	defer clear(raw)
	maximum, _ := l.headerCap()
	if len(raw) > maximum {
		return ErrProtocol
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(raw)))
	if err = writeAll(w, prefix[:]); err != nil {
		return err
	}
	if err = writeAll(w, raw); err != nil {
		return err
	}
	return writeAll(w, j.Body)
}

func (m *NativeMatch) UnmarshalJSON(raw []byte) error {
	type plain NativeMatch
	var v plain
	if err := gateipc.DecodeWebObject(raw, &v, "rule_id", "phase", "severity"); err != nil {
		return ErrEvidence
	}
	*m = NativeMatch(v)
	return nil
}
func ReadWorkerResult(r io.Reader, expected Binding) (InspectionResult, error) {
	raw, err := gateipc.ReadWebFrame(r)
	if err != nil {
		return InspectionResult{}, ErrProtocol
	}
	var result NativeResult
	if err = gateipc.DecodeWebObject(raw, &result, "binding", "completed", "body_complete", "phases_run", "processor_error", "intervention", "intervention_status", "anomaly_score", "score_source", "matches", "truncated_matches", "duration_ms"); err != nil {
		return InspectionResult{}, ErrEvidence
	}
	return SanitizeNativeResult(result, expected)
}
