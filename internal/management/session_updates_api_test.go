package management

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kltngfw/ngfw/internal/domain"
)

type sessionUpdateAPIFake struct {
	runtimeAPIFake
	id    string
	after uint64
}

func (f *sessionUpdateAPIFake) ReadSessionUpdates(_ context.Context, id string, after uint64) (domain.SessionUpdatePage, error) {
	f.id, f.after = id, after
	if id == "missing" {
		return domain.SessionUpdatePage{}, domain.ErrRuntimeSessionNotFound
	}
	if id == "full" {
		return domain.SessionUpdatePage{}, domain.ErrSessionWatchCapacity
	}
	return domain.SessionUpdatePage{SessionID: id, RetentionSeconds: 10, Items: []domain.SessionDelta{{Sequence: 1, Changes: map[string]string{"bytes_original": "2000"}}}}, nil
}
func TestSessionUpdateReadIsAuthenticatedBoundedAndDoesNotRevoke(t *testing.T) {
	fake := &sessionUpdateAPIFake{}
	api := newRuntimeAPIForTest(t, &fake.runtimeAPIFake)
	api.Runtime = fake
	api.Token = "test-token"
	handler := api.Handler()
	for _, tc := range []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/api/v1/sessions/sess-A/updates?after=7", "", 401},
		{"GET", "/api/v1/sessions/sess-A/updates?after=7", "test-token", 200},
		{"GET", "/api/v1/sessions/sess-A/updates?after=no", "test-token", 400},
		{"DELETE", "/api/v1/sessions/sess-A/updates", "test-token", 405},
		{"GET", "/api/v1/sessions/missing/updates", "test-token", 404},
		{"GET", "/api/v1/sessions/full/updates", "test-token", 429},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s %s status=%d body=%s", tc.method, tc.path, w.Code, w.Body)
		}
		if w.Code == 200 {
			var out struct {
				Data domain.SessionUpdatePage `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if fake.id != "sess-A" || fake.after != 7 || out.Data.Items[0].Changes["bytes_original"] != "2000" {
				t.Fatalf("bad sparse response: %+v", out)
			}
		}
	}
}
