package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestUnassembledM5CannotInvokeLegacyApplyOrChangeCandidate(t *testing.T) {
	m, e := config.NewManager(t.TempDir(), config.Defaults())
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	s := NewRuntimeServiceAdapter(nil, m, func(context.Context, domain.Config) error { calls++; return nil })
	for _, enabled := range []bool{true, false} {
		target := config.Defaults()
		target.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: enabled}
		_, e = s.CommitConfig(context.Background(), target, 0, "test", "not installed", "")
		if e == nil || !strings.Contains(e.Error(), "M5_CAPABILITY_UNSUPPORTED") || calls != 0 || m.Running().NetworkServices != nil || m.Candidate().NetworkServices != nil {
			t.Fatalf("unassembled M5 was accepted: calls=%d error=%v", calls, e)
		}
	}
}
