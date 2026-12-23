package dataplane

import (
	"context"
	"errors"

	"github.com/kltngfw/ngfw/internal/domain"
)

// InspectionAdmissionKernelReader reuses bounded counter decoding without
// exposing the compiler's NGFW/tracked projection as INSPECTION telemetry.
// It requires the full placement identity, including hook and proof binding.
// The runtime coordinator must still verify static rules before publishing READY.
type InspectionAdmissionKernelReader struct{ inner *AdmissionKernelReader }

func NewInspectionAdmissionKernelReader(reader AdmissionTableReader, p *InspectionAdmissionPlacement) (*InspectionAdmissionKernelReader, error) {
	if reader == nil {
		return nil, errors.New("inspection counter reader required")
	}
	if _, err := p.Render(); err != nil {
		return nil, err
	}
	plan := p.chains.buckets.Clone()
	plan.Digest = p.Identity()
	for i := range plan.Rules {
		plan.Rules[i].Rule.Target = "INSPECTION"
		plan.Rules[i].Rule.AlgorithmID = AdmissionInspectionAlgorithm
	}
	// This value is decoding context only, never a serializable executable plan.
	return &InspectionAdmissionKernelReader{inner: &AdmissionKernelReader{reader: reader, plan: plan}}, nil
}

func (r *InspectionAdmissionKernelReader) ReadAll(ctx context.Context) ([]domain.AdmissionStatistics, error) {
	if r == nil || r.inner == nil {
		return nil, errors.New("inspection counter reader unavailable")
	}
	return r.inner.ReadAll(ctx)
}

func (r *InspectionAdmissionKernelReader) ReadAdmissionCounters(ctx context.Context, rule, epoch string) (domain.AdmissionStatistics, error) {
	if r == nil || r.inner == nil {
		return domain.AdmissionStatistics{}, errors.New("inspection counter reader unavailable")
	}
	return r.inner.ReadAdmissionCounters(ctx, rule, epoch)
}
