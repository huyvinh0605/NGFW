package session

import (
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// activeSession owns the observed tuple pair and runtime metadata. The DTO
// materializes translated and NAT views only for readers that need them.
type activeSession struct {
	ObservationVersion    uint64
	HostAddressGeneration uint64
	SessionID             string
	Identity              domain.ConntrackIdentity
	ReplyTuple            *domain.Tuple
	IPFamily              domain.IPFamily
	Protocol              uint8
	ConnectionType        domain.ConnectionType
	SourceZone            string
	DestinationZone       string
	State                 domain.SessionState
	CreatedAt             time.Time
	LastSeen              time.Time
	LastObservedAt        time.Time
	ExpiresAt             *time.Time
	ClosedAt              *time.Time
	PacketsOriginal       uint64
	BytesOriginal         uint64
	PacketsReply          uint64
	BytesReply            uint64
	MatchedPolicyID       string
	PolicyGeneration      uint64
	Decision              domain.Decision
	DecisionGeneration    uint64
	DecisionReason        string
	CacheState            domain.CacheState
	InvalidatedAt         *time.Time
	InvalidationReason    string
	KernelEpoch           uint16
	KernelMark            uint32
	ProxyUpstream         bool
	KernelCacheVerified   bool
	EffectiveDecision     domain.Decision
	Revoked               bool
	Revision              uint64
	Quality               domain.SessionQuality
	Inspection            *domain.SessionInspection
}

func materializeSession(value *activeSession) domain.RuntimeSession {
	out := domain.RuntimeSession{
		ObservationVersion:    value.ObservationVersion,
		HostAddressGeneration: value.HostAddressGeneration,
		SessionID:             value.SessionID,
		Identity:              value.Identity,
		ReplyTuple:            value.ReplyTuple,
		IPFamily:              value.IPFamily,
		Protocol:              value.Protocol,
		ConnectionType:        value.ConnectionType,
		SourceZone:            value.SourceZone,
		DestinationZone:       value.DestinationZone,
		State:                 value.State,
		CreatedAt:             value.CreatedAt,
		LastSeen:              value.LastSeen,
		LastObservedAt:        value.LastObservedAt,
		ExpiresAt:             value.ExpiresAt,
		ClosedAt:              value.ClosedAt,
		PacketsOriginal:       value.PacketsOriginal,
		BytesOriginal:         value.BytesOriginal,
		PacketsReply:          value.PacketsReply,
		BytesReply:            value.BytesReply,
		MatchedPolicyID:       value.MatchedPolicyID,
		PolicyGeneration:      value.PolicyGeneration,
		Decision:              value.Decision,
		DecisionGeneration:    value.DecisionGeneration,
		DecisionReason:        value.DecisionReason,
		CacheState:            value.CacheState,
		InvalidatedAt:         value.InvalidatedAt,
		InvalidationReason:    value.InvalidationReason,
		KernelEpoch:           value.KernelEpoch,
		KernelMark:            value.KernelMark,
		ProxyUpstream:         value.ProxyUpstream,
		KernelCacheVerified:   value.KernelCacheVerified,
		EffectiveDecision:     value.EffectiveDecision,
		Revoked:               value.Revoked,
		Revision:              value.Revision,
		Quality:               value.Quality,
		Inspection:            value.Inspection,
	}.Clone()
	out.OriginalTuple = out.Identity.Original
	out.NAT = makeNAT(out.OriginalTuple, out.ReplyTuple)
	out.TranslatedTuple = translatedTuple(out.ReplyTuple)
	return out
}
