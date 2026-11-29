package connectivity

import (
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/config"
	"github.com/kltngfw/ngfw/internal/domain"
)

func TestLegacyActivationCannotSilentlyIgnoreEnabledM5(t *testing.T) {
	c := config.Defaults()
	c.NetworkServices = &domain.NetworkServicesConfig{Schema: 1, Enabled: true}
	if _, e := CompileForCapabilities(c, 1, Capabilities{Inspection: true, RequestGate: true}); e == nil || !strings.Contains(e.Error(), "M5_CAPABILITY_UNSUPPORTED") {
		t.Fatalf("M5 accepted without an activation coordinator: %v", e)
	}
	c.NetworkServices.Enabled = false
	if _, e := CompileForCapabilities(c, 1, Capabilities{Inspection: true, RequestGate: true}); e != nil {
		t.Fatal("disabled feature changed legacy activation", e)
	}
}
