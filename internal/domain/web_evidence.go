package domain

import "time"

// WebRequestEvidence extends the existing request evidence owner. It contains
// public artifact identities, bounded detector facts and redacted request
// previews, never capabilities or a second copy of M2 session state.
type RequestHeadPreview struct {
	RequestLine      string `json:"request_line"`
	Headers          string `json:"headers"`
	LineTruncated    bool   `json:"line_truncated,omitempty"`
	HeadersTruncated bool   `json:"headers_truncated,omitempty"`
	Redacted         bool   `json:"redacted,omitempty"`
}

type RequestBodyPreview struct {
	Head      *RequestHeadPreview `json:"request_head,omitempty"`
	Format    string              `json:"format"`
	Text      string              `json:"text,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
	Redacted  bool                `json:"redacted,omitempty"`
}

type WebRequestEvidence struct {
	Preview          *RequestBodyPreview `json:"body_preview,omitempty"`
	Backend          WebBackend          `json:"backend"`
	RuntimeEpoch     string              `json:"runtime_epoch"`
	WorkerEpoch      string              `json:"worker_epoch"`
	BundleID         string              `json:"bundle_id"`
	BundleDigest     string              `json:"bundle_digest"`
	ProfileDigest    string              `json:"profile_digest"`
	RulesDigest      string              `json:"rules_digest"`
	RawDigest        string              `json:"raw_digest"`
	InspectionDigest string              `json:"inspection_digest,omitempty"`
	Mode             string              `json:"mode"`
	Scope            string              `json:"scope"`
	BodyComplete     bool                `json:"body_complete"`
	PhasesRun        []uint16            `json:"phases_run"`
	WouldBlock       bool                `json:"would_block"`
	AnomalyScore     *uint32             `json:"anomaly_score"`
	ScoreSource      string              `json:"score_source,omitempty"`
	MatchesTruncated uint32              `json:"matches_truncated"`
	Forward          *WebForwardEvidence `json:"forward,omitempty"`
}

type WebForwardEvidence struct {
	ReportID              string    `json:"report_id"`
	Sequence              uint64    `json:"sequence"`
	State                 string    `json:"state"`
	Failure               string    `json:"failure"`
	Terminal              bool      `json:"terminal"`
	RequestBytesAttempted uint64    `json:"request_bytes_attempted"`
	ResponseStatus        *uint16   `json:"response_status"`
	ResponseComplete      *bool     `json:"response_complete"`
	ObservedAt            time.Time `json:"observed_at"`
}

func (w *WebRequestEvidence) Clone() *WebRequestEvidence {
	if w == nil {
		return nil
	}
	out := *w
	if w.Preview != nil {
		p := *w.Preview
		if p.Head != nil {
			h := *p.Head
			p.Head = &h
		}
		out.Preview = &p
	}
	out.PhasesRun = append([]uint16(nil), w.PhasesRun...)
	if w.AnomalyScore != nil {
		v := *w.AnomalyScore
		out.AnomalyScore = &v
	}
	if w.Forward != nil {
		f := *w.Forward
		if f.ResponseStatus != nil {
			v := *f.ResponseStatus
			f.ResponseStatus = &v
		}
		if f.ResponseComplete != nil {
			v := *f.ResponseComplete
			f.ResponseComplete = &v
		}
		out.Forward = &f
	}
	return &out
}
