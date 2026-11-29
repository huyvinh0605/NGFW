package management

import (
	"net/http/httptest"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

func TestSessionConnectionTypeQuery(t *testing.T) {
	for _, kind := range []domain.ConnectionType{domain.ConnectionForward, domain.ConnectionIn, domain.ConnectionOut} {
		query, err := parseSessionQuery(httptest.NewRequest("GET", "/api/v1/sessions?connection_type="+string(kind), nil))
		if err != nil || query.ConnectionType != kind {
			t.Fatalf("kind=%s query=%+v error=%v", kind, query, err)
		}
	}
	if _, err := parseSessionQuery(httptest.NewRequest("GET", "/api/v1/sessions?connection_type=LOCAL", nil)); err == nil {
		t.Fatal("invalid connection type accepted")
	}
}
