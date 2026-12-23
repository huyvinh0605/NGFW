// Package bridge owns the authenticated Squid metadata protocol. Policy,
// conntrack ownership and decisions remain in the existing NGFW engine.
package bridge

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/gateipc"
)

type Uint64 = gateipc.WebUint64

var ErrProtocol = errors.New("WEB_BRIDGE_INVALID")

type RuntimeBinding struct {
	EngineInstanceID string `json:"engine_instance_id"`
	RuntimeEpoch     string `json:"runtime_epoch"`
	WorkerEpoch      string `json:"worker_epoch"`
	Generation       Uint64 `json:"generation"`
}

func (r RuntimeBinding) Validate() error {
	if !domain.ValidGateInstanceID(r.EngineInstanceID) || !domain.ValidGateInstanceID(r.RuntimeEpoch) || !domain.ValidGateInstanceID(r.WorkerEpoch) || r.Generation == 0 {
		return ErrProtocol
	}
	return nil
}

func (r *RuntimeBinding) UnmarshalJSON(raw []byte) error {
	type plain RuntimeBinding
	var next plain
	if err := gateipc.DecodeWebObject(raw, &next, "engine_instance_id", "runtime_epoch", "worker_epoch", "generation"); err != nil {
		return ErrProtocol
	}
	if err := RuntimeBinding(next).Validate(); err != nil {
		return err
	}
	*r = RuntimeBinding(next)
	return nil
}

type Operation string

const (
	OpenConnection  Operation = "open_connection"
	BeginRequest    Operation = "begin_request"
	ClaimICAP       Operation = "claim_icap"
	AuthorizeWrite  Operation = "authorize_write"
	ForwardResult   Operation = "forward_result"
	ReleaseLease    Operation = "release_lease"
	CloseConnection Operation = "close_connection"
	Quiesce         Operation = "quiesce"
)

type Request struct {
	Version       uint16          `json:"version"`
	CorrelationID string          `json:"correlation_id"`
	Operation     Operation       `json:"operation"`
	Payload       json.RawMessage `json:"payload"`
}

func DecodeRequest(raw []byte) (Request, error) {
	var r Request
	if err := gateipc.DecodeWebObject(raw, &r, "version", "correlation_id", "operation", "payload"); err != nil || r.Version != gateipc.WebProtocolVersion || !domain.ValidGateInstanceID(r.CorrelationID) {
		return Request{}, ErrProtocol
	}
	switch r.Operation {
	case OpenConnection, BeginRequest, ClaimICAP, AuthorizeWrite, ForwardResult, ReleaseLease, CloseConnection, Quiesce:
	default:
		return Request{}, ErrProtocol
	}
	if len(r.Payload) == 0 || r.Payload[0] != '{' {
		return Request{}, ErrProtocol
	}
	return r, nil
}

type Response struct {
	Version       uint16    `json:"version"`
	CorrelationID string    `json:"correlation_id"`
	Operation     Operation `json:"operation"`
	OK            bool      `json:"ok"`
	Code          string    `json:"code"`
	Generation    Uint64    `json:"generation"`
	DecisionID    string    `json:"decision_id"`
	Payload       any       `json:"payload"`
}

type ConnectionOpen struct {
	Runtime        RuntimeBinding `json:"runtime"`
	ConnectionID   string         `json:"connection_id"`
	SourceIP       string         `json:"source_ip"`
	SourcePort     uint16         `json:"source_port"`
	OriginalIP     string         `json:"original_ip"`
	OriginalPort   uint16         `json:"original_port"`
	LocalIP        string         `json:"local_ip"`
	LocalPort      uint16         `json:"local_port"`
	NamespaceInode Uint64         `json:"namespace_inode"`
	ConntrackZone  uint16         `json:"conntrack_zone"`
	Protocol       string         `json:"protocol"`
	IsTLS          *bool          `json:"is_tls"`
	SNI            string         `json:"sni"`
}

func DecodeConnectionOpen(raw []byte) (ConnectionOpen, error) {
	var c ConnectionOpen
	err := gateipc.DecodeWebObject(raw, &c, "runtime", "connection_id", "source_ip", "source_port", "original_ip", "original_port", "local_ip", "local_port", "namespace_inode", "conntrack_zone", "protocol", "is_tls", "sni")
	if err != nil || c.Validate() != nil {
		return ConnectionOpen{}, ErrProtocol
	}
	return c, nil
}

func (c ConnectionOpen) Validate() error {
	if c.Runtime.Validate() != nil || !domain.ValidGateInstanceID(c.ConnectionID) || !ipv4(c.SourceIP) || !ipv4(c.OriginalIP) || !ipv4(c.LocalIP) || c.SourcePort == 0 || c.OriginalPort == 0 || c.LocalPort == 0 || c.NamespaceInode == 0 || c.Protocol != "TCP" || c.IsTLS == nil || (!*c.IsTLS && c.SNI != "") || len(c.SNI) > 253 {
		return ErrProtocol
	}
	for _, ch := range c.SNI {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-') {
			return ErrProtocol
		}
	}
	return nil
}

func ipv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.String() == s
}

type RequestBegin struct {
	Runtime             RuntimeBinding `json:"runtime"`
	ConnectionID        string         `json:"connection_id"`
	ConnectionTicket    string         `json:"connection_ticket"`
	MasterTransactionID Uint64         `json:"master_transaction_id"`
	Attempt             uint8          `json:"attempt"`
	HeaderDigest        string         `json:"header_digest"`
	HeaderBytes         Uint64         `json:"header_bytes"`
	DeclaredBodyBytes   *Uint64        `json:"declared_body_bytes"`
}

func DecodeRequestBegin(raw []byte) (RequestBegin, error) {
	var r RequestBegin
	err := gateipc.DecodeWebObject(raw, &r, "runtime", "connection_id", "connection_ticket", "master_transaction_id", "attempt", "header_digest", "header_bytes", "declared_body_bytes")
	if err != nil || r.Runtime.Validate() != nil || !domain.ValidGateInstanceID(r.ConnectionID) || !domain.ValidGateInstanceID(r.ConnectionTicket) || r.MasterTransactionID == 0 || r.Attempt != 1 || !digest(r.HeaderDigest) || r.HeaderBytes == 0 || r.HeaderBytes > 65536 || r.DeclaredBodyBytes != nil && *r.DeclaredBodyBytes > 1048576 {
		return RequestBegin{}, ErrProtocol
	}
	return r, nil
}

func digest(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

type ApprovedBinding struct {
	RequestID    string `json:"request_id"`
	ConnectionID string `json:"connection_id"`
	RuntimeEpoch string `json:"runtime_epoch"`
	Generation   Uint64 `json:"generation"`
	RawDigest    string `json:"raw_digest"`
	EntityBytes  Uint64 `json:"entity_bytes"`
}

func (b *ApprovedBinding) UnmarshalJSON(raw []byte) error {
	type plain ApprovedBinding
	var n plain
	err := gateipc.DecodeWebObject(raw, &n, "request_id", "connection_id", "runtime_epoch", "generation", "raw_digest", "entity_bytes")
	if err != nil || !domain.ValidGateInstanceID(n.RequestID) || !domain.ValidGateInstanceID(n.ConnectionID) || !domain.ValidGateInstanceID(n.RuntimeEpoch) || n.Generation == 0 || !digest(n.RawDigest) || n.EntityBytes > 1048576 {
		return ErrProtocol
	}
	*b = ApprovedBinding(n)
	return nil
}

type ReleaseClaim struct {
	Runtime       RuntimeBinding  `json:"runtime"`
	Binding       ApprovedBinding `json:"binding"`
	DecisionID    string          `json:"decision_id"`
	PendingTicket string          `json:"pending_ticket"`
	LeaseID       string          `json:"lease_id"`
}

func DecodeReleaseClaim(raw []byte) (ReleaseClaim, error) {
	var r ReleaseClaim
	err := gateipc.DecodeWebObject(raw, &r, "runtime", "binding", "decision_id", "pending_ticket", "lease_id")
	if err != nil || r.Runtime.Validate() != nil || !domain.ValidGateInstanceID(r.DecisionID) || !domain.ValidGateInstanceID(r.PendingTicket) || !domain.ValidGateInstanceID(r.LeaseID) || r.Runtime.Generation != r.Binding.Generation || r.Runtime.RuntimeEpoch != r.Binding.RuntimeEpoch {
		return ReleaseClaim{}, ErrProtocol
	}
	return r, nil
}

type ConnectionDecision struct {
	Runtime          RuntimeBinding `json:"runtime"`
	ConnectionID     string         `json:"connection_id"`
	ConnectionTicket string         `json:"connection_ticket"`
	Action           string         `json:"action"`
	UpstreamIP       string         `json:"upstream_ip"`
	UpstreamPort     uint16         `json:"upstream_port"`
	ExpiresInMS      uint32         `json:"expires_in_ms"`
}

type RequestLease struct {
	Runtime           RuntimeBinding `json:"runtime"`
	ConnectionID      string         `json:"connection_id"`
	RequestID         string         `json:"request_id"`
	RequestOrdinal    Uint64         `json:"request_ordinal"`
	LeaseID           string         `json:"lease_id"`
	ICAPTicket        string         `json:"icap_ticket"`
	HeldCapacityBytes Uint64         `json:"held_capacity_bytes"`
	RequestTimeoutMS  uint32         `json:"request_timeout_ms"`
}

type ReleasePermit struct {
	Runtime     RuntimeBinding  `json:"runtime"`
	Binding     ApprovedBinding `json:"binding"`
	PermitID    string          `json:"permit_id"`
	ExpiresInMS uint32          `json:"expires_in_ms"`
}
