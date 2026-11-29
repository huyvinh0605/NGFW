package management

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type pairedAPIRuntime struct {
	*runtimeAPIFake
	caps      domain.NetworkServicesCapabilities
	err       error
	rollbacks int
}

func (s *pairedAPIRuntime) NetworkServicesCapabilities(context.Context) (domain.NetworkServicesCapabilities, error) {
	return s.caps, s.err
}
func (s *pairedAPIRuntime) NetworkServicesStatus(context.Context, domain.NetworkStatusQuery) (domain.NetworkStatusPage, error) {
	return domain.NetworkStatusPage{}, domain.ErrNetworkStatusUnavailable
}
func (s *pairedAPIRuntime) RollbackConfig(context.Context, string, string, string) (domain.ConfigVersion, error) {
	s.rollbacks++
	return s.version, nil
}

type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
	err      error
}

func (w *deadlineWriter) SetWriteDeadline(d time.Time) error { w.deadline = d; return w.err }

func TestM5HTTPConfigDeadline(t *testing.T) {
	for _, path := range []string{"commit", "rollback"} {
		t.Run(path, func(t *testing.T) {
			base := &runtimeAPIFake{}
			a := newRuntimeAPIForTest(t, base)
			a.Token = "token"
			paired := &pairedAPIRuntime{runtimeAPIFake: base, caps: domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}, ConfigMutationTimeoutMS: 190000}}
			a.Runtime = paired
			request := func() *http.Request {
				r := httptest.NewRequest("POST", "/api/v1/policies/"+path, strings.NewReader(`{"expected_version":0}`))
				r.Header.Set("Authorization", "Bearer token")
				return r
			}
			// A writer unable to extend its deadline must fail before delegation.
			w := httptest.NewRecorder()
			a.Handler().ServeHTTP(w, request())
			if w.Code != 503 || !strings.Contains(w.Body.String(), "M5_HTTP_DEADLINE_UNSUPPORTED") || base.commitCalls != 0 || paired.rollbacks != 0 {
				t.Fatal(w.Code, w.Body.String(), base.commitCalls, paired.rollbacks)
			}
			if len(a.audit) != 1 {
				t.Fatal("failed config negotiation was not audited")
			}
			failed := &deadlineWriter{ResponseRecorder: httptest.NewRecorder(), err: errors.New("unsupported writer")}
			a.Handler().ServeHTTP(failed, request())
			if failed.Code != 503 || base.commitCalls != 0 || paired.rollbacks != 0 {
				t.Fatal("deadline error mutated config")
			}
			good := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			a.Handler().ServeHTTP(good, request())
			if good.Code != 200 {
				t.Fatal(good.Code, good.Body.String())
			}
			if remaining := time.Until(good.deadline); remaining < 199*time.Second || remaining > 200*time.Second {
				t.Fatal(remaining)
			}
			if base.commitCalls+paired.rollbacks != 1 {
				t.Fatal("unexpected mutation count")
			}
		})
	}
}

func TestM5HTTPLegacyAndAuth(t *testing.T) {
	base := &runtimeAPIFake{}
	a := newRuntimeAPIForTest(t, base)
	a.Token = "token"
	s := &pairedAPIRuntime{runtimeAPIFake: base, caps: domain.NetworkServicesCapabilities{Schema: 1, Supported: []string{"routing"}}}
	a.Runtime = s
	r := httptest.NewRequest("POST", "/api/v1/policies/commit", strings.NewReader(`{"expected_version":0}`))
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || base.commitCalls != 1 {
		t.Fatal("read-only support changed legacy commit", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("POST", "/api/v1/policies/commit", strings.NewReader(`{"expected_version":1}`))
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 401 || base.commitCalls != 1 {
		t.Fatal("auth bypass")
	}
	s.err = domain.ErrNetworkServicesUnsupported
	r = httptest.NewRequest("POST", "/api/v1/policies/commit", strings.NewReader(`{"expected_version":1}`))
	r.Header.Set("Authorization", "Bearer token")
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 200 || base.commitCalls != 2 {
		t.Fatal("unsupported optional capability broke legacy commit", w.Code, w.Body.String())
	}
	s.err = errors.New("private engine path")
	r = httptest.NewRequest("POST", "/api/v1/policies/commit", strings.NewReader(`{"expected_version":2}`))
	r.Header.Set("Authorization", "Bearer token")
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 503 || base.commitCalls != 2 || strings.Contains(w.Body.String(), "private engine path") {
		t.Fatal("ambiguous negotiation sent a mutation", w.Code, w.Body.String())
	}
}
