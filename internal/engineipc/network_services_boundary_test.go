package engineipc

import (
	"context"
	"strings"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestM5CannotBeSilentlySentToUnnegotiatedEngine(t *testing.T) {
	c := NewRuntimeClient("does-not-exist")
	_, e := c.CommitConfig(context.Background(), domain.Config{NetworkServices: &domain.NetworkServicesConfig{Schema: 1}}, 1, "test", "", "id")
	if e == nil || !strings.Contains(e.Error(), "M5_CAPABILITY_UNSUPPORTED") {
		t.Fatal("client attempted legacy IPC without schema negotiation", e)
	}
}
