package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// Only these fields may cross the persistence boundary. Never serialize a request,
// RuleMessage, native log entry, or the full decision.
type auditLine struct {
	Timestamp time.Time             `json:"timestamp"`
	ID        string                `json:"transaction_id"`
	Rule      uint32                `json:"rule_id"`
	Severity  string                `json:"severity"`
	Action    domain.RequestVerdict `json:"action"`
}

const auditLimit = 2 << 20
const auditFiles = 4
const retention = 7 * 24 * time.Hour

type WebAuditLog struct {
	dir        string
	queue      chan auditLine
	dropped    atomic.Uint64
	stop, done chan struct{}
}

func StartWebAuditLog() *WebAuditLog {
	a := &WebAuditLog{dir: "/var/log/enel-modsecurity", queue: make(chan auditLine, 2048), stop: make(chan struct{}), done: make(chan struct{})}
	go a.run()
	return a
}

func (a *WebAuditLog) publish(r *waf.InspectionResult, v domain.RequestVerdict) {
	if len(r.Matches) == 0 || !domain.ValidGateInstanceID(r.Binding.RequestID) || (v != domain.RequestAllow && v != domain.RequestBlock) {
		return
	}
	now := time.Now().UTC()
	for _, m := range r.Matches {
		id, err := strconv.ParseUint(m.RuleID, 10, 31)
		if err != nil || id == 0 {
			continue
		}
		switch m.Severity {
		case "EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG":
		default:
			continue
		}
		select {
		case a.queue <- auditLine{now, r.Binding.RequestID, uint32(id), m.Severity, v}:
		default:
			a.dropped.Add(1)
		}
	}
}
func (a *WebAuditLog) Close() {
	close(a.stop)
	select {
	case <-a.done:
	case <-time.After(time.Second):
	}
}
func (a *WebAuditLog) run() {
	defer close(a.done)
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	if a.prune(time.Now()) != nil {
		slog.Warn("Web audit storage unavailable")
	}
	for {
		select {
		case e := <-a.queue:
			if a.append(e) != nil {
				if a.dropped.Add(1) == 1 {
					slog.Warn("Web audit write failed")
				}
			}
		case now := <-tick.C:
			if a.prune(now) != nil {
				slog.Warn("Web audit retention unavailable")
			}
			if n := a.dropped.Swap(0); n > 0 {
				slog.Warn("Web audit records dropped", "count", n)
			}
		case <-a.stop:
			for len(a.queue) > 0 {
				_ = a.append(<-a.queue)
			}
			return
		}
	}
}
func (a *WebAuditLog) path(i int) string {
	p := filepath.Join(a.dir, "audit.jsonl")
	if i == 0 {
		return p
	}
	return fmt.Sprintf("%s.%d", p, i)
}

var errAudit = errors.New("unsafe audit storage")

func (a *WebAuditLog) checkDir() error {
	d, err := os.Lstat(a.dir)
	if err != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return errAudit
	}
	return nil
}
func (a *WebAuditLog) prune(now time.Time) error {
	if err := a.checkDir(); err != nil {
		return err
	}
	for i := 0; i < auditFiles; i++ {
		p := a.path(i)
		f, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 {
			return errAudit
		}
		// Daily rotation bounds the age of the oldest line in each segment.
		if now.Sub(f.ModTime()) >= retention-24*time.Hour {
			if err = os.Remove(p); err != nil {
				return err
			}
		}
	}
	return nil
}
func (a *WebAuditLog) append(e auditLine) error {
	if err := a.checkDir(); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p := a.path(0)
	f, err := os.Lstat(p)
	if err == nil {
		if !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 {
			return errAudit
		}
		if f.Size()+int64(len(b)) > auditLimit || f.ModTime().UTC().Truncate(24*time.Hour) != e.Timestamp.UTC().Truncate(24*time.Hour) {
			if err = a.prune(e.Timestamp); err != nil {
				return err
			}
			for i := auditFiles - 1; i > 0; i-- {
				if err = os.Rename(a.path(i-1), a.path(i)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return errors.Join(err, out.Close())
}
