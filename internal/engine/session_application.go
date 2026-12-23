package engine

import (
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

// enrichApplicationProtocols projects existing evidence without changing policy,
// M2 state, or inspection selection. Scan the bounded M4 store once per page;
// never copy request bodies or perform a request per session.
func (service *GateService) enrichApplicationProtocols(items []domain.RuntimeSession) {
	indices := make(map[string]int, len(items))
	for i := range items {
		indices[items[i].SessionID] = i
		items[i].ApplicationProtocol = nil
		if inspection := items[i].Inspection; inspection != nil {
			app := inspection.Application.Clone()
			if app.Name != "" && app.Name != "UNKNOWN" {
				items[i].ApplicationProtocol = &app
			}
		}
	}
	if service == nil || len(items) == 0 {
		return
	}
	service.gateMu.Lock()
	defer service.gateMu.Unlock()
	now := time.Now()
	latest := make(map[int]uint64, len(items))
	for _, record := range service.gateDecisions {
		e := record.evidence
		i, ok := indices[e.Context.SessionID]
		if !ok || !now.Before(record.expires) || e.ObservedAt.Before(items[i].CreatedAt) {
			continue
		}
		if e.Context.Scheme != "http" && e.Context.Scheme != "https" {
			continue
		}
		if seq, seen := latest[i]; seen && seq >= e.Sequence {
			continue
		}
		latest[i] = e.Sequence
		observed := e.ObservedAt
		items[i].ApplicationProtocol = &domain.ApplicationIdentity{
			Name: strings.ToUpper(e.Context.Scheme), Source: domain.ApplicationSourceDPIParser,
			Confidence: domain.ApplicationConfidenceVerified, LastSeen: &observed,
			EvidenceID: e.EventID,
		}
	}
}
