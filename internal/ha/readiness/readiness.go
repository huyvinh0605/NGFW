// Package readiness provides the bounded local contract between the engine and
// the unprivileged Keepalived health helper. It never changes a VIP or a route.
package readiness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sync"
	"time"

	ns "github.com/kltngfw/ngfw/internal/networkservices"
)

const Path = "/run/ngfw-m5/ha-ready.json"

// HelperPath is installer-owned and never supplied by Candidate.
const HelperPath = "/usr/libexec/ngfw/ngfw-ha-health"
const MaxBytes = 8192
const MaxAge = 5 * time.Second

type ReadyRecord struct {
	Schema       uint16          `json:"schema"`
	BootID       string          `json:"boot_id"`
	Generation   ns.Generation   `json:"generation"`
	WrittenAt    time.Time       `json:"written_at"`
	MonotonicNS  int64           `json:"monotonic_ns"`
	Ready        bool            `json:"ready"`
	Dependencies map[string]bool `json:"dependencies"`
}
type Authority struct {
	Generation   ns.Generation
	InFlight     bool
	Verified     bool
	Dependencies map[string]bool
}
type Publisher interface{ Publish([]byte) error }
type Options struct {
	Clock     ns.Clock
	BootID    func() (string, error)
	Authority func(context.Context) (Authority, error)
	Publisher Publisher // production uses the installer-provisioned 0640 RuntimeFile
}
type Sink struct {
	mu      sync.Mutex
	options Options
}

var _ ns.ReadinessSink = (*Sink)(nil)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func dependency(s string) bool { return s == "ENGINE" || s == "M1" || s == "FRR" || s == "HAPROXY" }
func NewSink(o Options) (*Sink, error) {
	if o.Clock == nil || o.BootID == nil || o.Authority == nil || o.Publisher == nil {
		return nil, errors.New("M5_FIELD_INVALID: readiness dependencies")
	}
	return &Sink{options: o}, nil // disabled construction has no file/timer IO
}
func (s *Sink) Publish(ctx context.Context, g ns.Generation, ready bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if g == 0 {
		return errors.New("M5_FIELD_INVALID: readiness generation")
	}
	boot, e := s.options.BootID()
	now := s.options.Clock.BoottimeNS()
	if e != nil || !bootPattern.MatchString(boot) || now < 0 {
		return errors.New("M5_TOOL_UNAVAILABLE: boot identity/clock")
	}
	record := ReadyRecord{Schema: 1, BootID: boot, Generation: g, WrittenAt: s.options.Clock.Now().UTC(), MonotonicNS: now, Ready: false, Dependencies: map[string]bool{"ENGINE": false, "M1": false}}
	var rejected error
	if ready {
		a, e := s.options.Authority(ctx)
		valid := e == nil && a.Generation == g && !a.InFlight && a.Verified && len(a.Dependencies) <= 4 && a.Dependencies["ENGINE"] && a.Dependencies["M1"]
		for k := range a.Dependencies {
			valid = valid && dependency(k)
		}
		if valid {
			record.Ready = true
			record.Dependencies = map[string]bool{}
			for k, v := range a.Dependencies {
				record.Dependencies[k] = v
			}
		} else {
			rejected = errors.New("M5_RESOURCE_CONFLICT: readiness authority not accepted")
		}
	}
	raw, e := json.Marshal(record)
	if e != nil {
		return e
	}
	if len(raw) > MaxBytes {
		return errors.New("M5_OUTPUT_LIMIT: readiness record")
	}
	// A rejected ready=true overwrites any prior true record with false before
	// returning an error. A failed heartbeat cannot extend an old readiness lease.
	if e = s.options.Publisher.Publish(raw); e != nil {
		return e
	}
	return rejected
}

// Run starts only when explicitly invoked by enabled engine composition. The
// authority callback must fence activation, and verify accepted Running + M1;
// ordinary API health is never sufficient. Errors go to in-place status.
func (s *Sink) Run(ctx context.Context, onError func(error)) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a, e := s.options.Authority(ctx)
			if e == nil {
				e = s.Publish(ctx, a.Generation, true)
			}
			if e != nil && onError != nil {
				onError(e)
			}
		}
	}
}

func EvaluateReadiness(r ReadyRecord, boot string, now int64, g ns.Generation, required []string) error {
	if r.Schema != 1 || !r.Ready || !bootPattern.MatchString(boot) || r.BootID != boot || g == 0 || r.Generation != g || r.WrittenAt.IsZero() || r.MonotonicNS < 0 || now < r.MonotonicNS || now-r.MonotonicNS > int64(MaxAge) || len(r.Dependencies) > 4 || !r.Dependencies["ENGINE"] || !r.Dependencies["M1"] || len(required) > 4 {
		return errors.New("M5_NOT_READY")
	}
	for k := range r.Dependencies {
		if !dependency(k) {
			return errors.New("M5_NOT_READY")
		}
	}
	for _, k := range required {
		if !dependency(k) || !r.Dependencies[k] {
			return errors.New("M5_NOT_READY")
		}
	}
	return nil
}
func Decode(raw []byte) (ReadyRecord, error) {
	var r ReadyRecord
	if len(raw) == 0 || len(raw) > MaxBytes {
		return r, errors.New("invalid readiness record size")
	}
	// The tiny schema needs no general-purpose permissive JSON decoder. Reject
	// duplicate keys before unmarshalling can silently select the last value.
	tokens := json.NewDecoder(bytes.NewReader(raw))
	var scan func(int) error
	scan = func(depth int) error {
		if depth > 3 {
			return errors.New("readiness nesting")
		}
		t, e := tokens.Token()
		if e != nil {
			return e
		}
		switch t {
		case json.Delim('{'):
			keys := map[string]bool{}
			for tokens.More() {
				key, e := tokens.Token()
				if e != nil {
					return e
				}
				k, ok := key.(string)
				if !ok || keys[k] {
					return errors.New("duplicate readiness key")
				}
				keys[k] = true
				if e = scan(depth + 1); e != nil {
					return e
				}
			}
			_, e = tokens.Token()
			return e
		case json.Delim('['):
			return errors.New("readiness arrays unsupported")
		}
		return nil
	}
	if e := scan(0); e != nil {
		return r, e
	}
	if _, e := tokens.Token(); e != io.EOF {
		return r, errors.New("trailing readiness JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&r); e != nil {
		return r, e
	}
	if r.Schema != 1 || r.Generation == 0 || !bootPattern.MatchString(r.BootID) || r.WrittenAt.IsZero() || r.MonotonicNS < 0 || r.Dependencies == nil || len(r.Dependencies) > 4 {
		return r, errors.New("incomplete readiness record")
	}
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return r, e
	}
	for _, key := range []string{"schema", "boot_id", "generation", "written_at", "monotonic_ns", "ready", "dependencies"} {
		v, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return r, errors.New("incomplete readiness record")
		}
	}
	var deps map[string]json.RawMessage
	if e := json.Unmarshal(fields["dependencies"], &deps); e != nil {
		return r, e
	}
	for _, v := range deps {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return r, errors.New("null readiness dependency")
		}
	}
	return r, nil
}
