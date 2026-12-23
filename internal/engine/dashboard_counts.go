package engine

import (
	"github.com/kltngfw/ngfw/internal/domain"
	"time"
)

func (s *RuntimeServiceAdapter) dashboardCounts() *domain.DashboardCounters {
	now := time.Now().UTC()
	active, allowed := s.Runtime.Store.DashboardCounts(s.Runtime.CurrentGeneration())
	out := &domain.DashboardCounters{Active: active, Allowed: allowed, SampledAt: now, Scope: "M2 active store; retained M3/WAF evidence"}
	if inspection := s.Runtime.InspectionRuntime(); inspection != nil {
		out.M3Blocked = inspection.SecurityEvents().BlockedCount()
	}
	if s.Gate != nil {
		s.Gate.gateMu.Lock()
		for _, record := range s.Gate.gateDecisions {
			if now.Before(record.expires) && record.evidence.Web != nil && record.evidence.Decision.Verdict == domain.RequestBlock && record.evidence.Decision.ReasonCode == "WEB_WAF_BLOCK" {
				out.WAFBlocked++
			}
		}
		s.Gate.gateMu.Unlock()
	}
	return out
}
