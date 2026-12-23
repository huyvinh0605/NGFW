package bridge

import (
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

// LeaseRelease acknowledges destruction of the connector's last reader/buffer.
// It is not a forward verdict, connection close, or evidence of worker reaping.
// The broker must bind all IDs to its retained authenticated worker incarnation.
type LeaseRelease struct {
	Runtime      RuntimeBinding `json:"runtime"`
	ConnectionID string         `json:"connection_id"`
	RequestID    string         `json:"request_id"`
	LeaseID      string         `json:"lease_id"`
}

func DecodeLeaseRelease(raw []byte) (LeaseRelease, error) {
	var r LeaseRelease
	err := gateipc.DecodeWebObject(raw, &r, "runtime", "connection_id", "request_id", "lease_id")
	if err != nil || r.Runtime.Validate() != nil || !domain.ValidGateInstanceID(r.ConnectionID) || !domain.ValidGateInstanceID(r.RequestID) || !domain.ValidGateInstanceID(r.LeaseID) {
		return LeaseRelease{}, ErrProtocol
	}
	return r, nil
}

type LeaseReceipt struct {
	Runtime      RuntimeBinding `json:"runtime"`
	ConnectionID string         `json:"connection_id"`
	RequestID    string         `json:"request_id"`
	LeaseID      string         `json:"lease_id"`
	Accepted     bool           `json:"accepted"`
	Duplicate    bool           `json:"duplicate"`
}
