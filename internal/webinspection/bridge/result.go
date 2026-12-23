package bridge

import (
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

// ForwardReport describes upstream facts, not a policy verdict or a response
// synthesized for the downstream client. Ordered/idempotent ledger processing
// belongs to the engine; validation here grants no permission to send HTTP.
type ForwardReport struct {
	Runtime               RuntimeBinding `json:"runtime"`
	RequestID             string         `json:"request_id"`
	ConnectionID          string         `json:"connection_id"`
	DecisionID            string         `json:"decision_id"`
	ReportID              string         `json:"report_id"`
	Sequence              Uint64         `json:"sequence"`
	State                 string         `json:"state"`
	Failure               string         `json:"failure"`
	Terminal              bool           `json:"terminal"`
	PermitID              string         `json:"permit_id"`
	RequestBytesAttempted Uint64         `json:"request_bytes_attempted"`
	ResponseStatus        *uint16        `json:"response_status"`
	ResponseComplete      *bool          `json:"response_complete"`
	Source                string         `json:"source"`
}

func DecodeForwardReport(raw []byte) (ForwardReport, error) {
	var r ForwardReport
	err := gateipc.DecodeWebObject(raw, &r, "runtime", "request_id", "connection_id", "decision_id", "report_id", "sequence", "state", "failure", "terminal", "permit_id", "request_bytes_attempted", "response_status", "response_complete", "source")
	if err != nil || r.Validate() != nil {
		return ForwardReport{}, ErrProtocol
	}
	return r, nil
}

// Validate is shared by strict wire decoding and the engine's typed adapter.
// It validates facts only and cannot authorize an upstream write.
func (r ForwardReport) Validate() error {
	if r.Runtime.Validate() != nil || !domain.ValidGateInstanceID(r.RequestID) || !domain.ValidGateInstanceID(r.ConnectionID) || !domain.ValidGateInstanceID(r.DecisionID) || !domain.ValidGateInstanceID(r.ReportID) || r.Sequence == 0 || r.Source != "SQUID_CONNECTOR" {
		return ErrProtocol
	}
	switch r.Failure {
	case "NONE", "CLIENT_ABORT", "UPSTREAM_CONNECT", "UPSTREAM_TLS", "UPSTREAM_WRITE", "UPSTREAM_READ", "RESPONSE_TRUNCATED", "CANCELLED":
	default:
		return ErrProtocol
	}
	if r.ResponseStatus != nil && (*r.ResponseStatus < 100 || *r.ResponseStatus > 599) || r.ResponseComplete != nil && r.ResponseStatus == nil {
		return ErrProtocol
	}
	if r.State != "NOT_ATTEMPTED" && !domain.ValidGateInstanceID(r.PermitID) {
		return ErrProtocol
	}
	switch r.State {
	case "NOT_ATTEMPTED":
		if !r.Terminal || r.PermitID != "" || r.RequestBytesAttempted != 0 || r.ResponseStatus != nil || r.ResponseComplete != nil {
			return ErrProtocol
		}
	case "STARTED":
		if r.Terminal || r.Sequence != 1 || r.Failure != "NONE" || r.ResponseStatus != nil || r.ResponseComplete != nil {
			return ErrProtocol
		}
	case "RESPONSE_RECEIVED":
		if !r.Terminal || r.ResponseStatus == nil || r.ResponseComplete == nil || !*r.ResponseComplete || r.Failure != "NONE" {
			return ErrProtocol
		}
	case "FAILED":
		if !r.Terminal || r.Failure == "NONE" || r.ResponseComplete != nil && *r.ResponseComplete {
			return ErrProtocol
		}
	case "UNKNOWN":
		if !r.Terminal || r.ResponseComplete != nil {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	return nil
}

type ResultReceipt struct {
	Runtime   RuntimeBinding `json:"runtime"`
	RequestID string         `json:"request_id"`
	ReportID  string         `json:"report_id"`
	Sequence  Uint64         `json:"sequence"`
	Accepted  bool           `json:"accepted"`
	Duplicate bool           `json:"duplicate"`
	Terminal  bool           `json:"terminal"`
}

func DecodePayload(request Request) (any, error) {
	switch request.Operation {
	case OpenConnection:
		return DecodeConnectionOpen(request.Payload)
	case BeginRequest:
		return DecodeRequestBegin(request.Payload)
	case AuthorizeWrite:
		return DecodeReleaseClaim(request.Payload)
	case ForwardResult:
		return DecodeForwardReport(request.Payload)
	case ReleaseLease:
		return DecodeLeaseRelease(request.Payload)
	case CloseConnection:
		return DecodeConnectionClose(request.Payload)
	default:
		// A recognized but unimplemented control operation must not receive OK.
		return nil, ErrProtocol
	}
}
