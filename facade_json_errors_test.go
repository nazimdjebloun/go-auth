package goauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONErrorsAnswersRouterErrorsInTheEnvelope(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	// Application routes under go-auth's prefixes stay the application's.
	f.mux.Handle("GET /admin/reports", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	f.mux.Handle("/admin/app/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "app 404", http.StatusNotFound) }))
	handler := f.a.JSONErrors(f.mux)

	serve := func(method, path, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	envelope := func(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		var body map[string]string
		if w.Code != status || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != code {
			t.Fatalf("%d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}

	t.Run("unknown path", func(t *testing.T) {
		envelope(t, serve("GET", "/auth/nope", ""), http.StatusNotFound, "route_not_found")
		envelope(t, serve("DELETE", "/admin/nope/7", ""), http.StatusNotFound, "route_not_found")
	})
	t.Run("wrong method keeps Allow", func(t *testing.T) {
		w := serve("GET", "/auth/login", "")
		envelope(t, w, http.StatusMethodNotAllowed, "method_not_allowed")
		if !strings.Contains(w.Header().Get("Allow"), "POST") {
			t.Fatalf("Allow=%q", w.Header().Get("Allow"))
		}
	})
	t.Run("cross-origin clients can read it", func(t *testing.T) {
		w := serve("GET", "/auth/nope", "http://localhost")
		envelope(t, w, http.StatusNotFound, "route_not_found")
		if w.Header().Get("Access-Control-Allow-Origin") != "http://localhost" {
			t.Fatalf("CORS headers missing: %v", w.Header())
		}
	})
	t.Run("matched routes are untouched", func(t *testing.T) {
		if w := serve("GET", "/auth/csrf-token", ""); w.Code != http.StatusOK {
			t.Fatalf("go-auth route: %d %s", w.Code, w.Body.String())
		}
		if w := serve("GET", "/admin/reports", ""); w.Code != http.StatusTeapot {
			t.Fatalf("application route: %d", w.Code)
		}
		if w := serve("GET", "/admin/app/missing", ""); w.Code != http.StatusNotFound || w.Body.String() != "app 404\n" {
			t.Fatalf("application sub-router: %d %q", w.Code, w.Body.String())
		}
	})
	t.Run("other requests reach the mux unchanged", func(t *testing.T) {
		if w := serve("GET", "/elsewhere", ""); w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
			t.Fatalf("outside the prefixes: %d %q", w.Code, w.Body.String())
		}
		if w := serve("GET", "/auth/../auth/me", ""); w.Code < 300 || w.Code > 399 {
			t.Fatalf("canonical-path redirect: %d", w.Code)
		}
		if w := serve("OPTIONS", "/auth/nope", "http://localhost"); strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("OPTIONS rewritten: %d %s", w.Code, w.Body.String())
		}
	})
}

// A root catch-all answers every unmatched request itself, wrong methods on
// go-auth paths included, so ServeMux generates no 404 or 405 to rewrite.
func TestJSONErrorsLeavesARootCatchAllInCharge(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	f.mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "app root", http.StatusNotFound) }))
	for _, request := range []struct{ method, path string }{{"GET", "/auth/nope"}, {"GET", "/auth/login"}} {
		w := httptest.NewRecorder()
		f.a.JSONErrors(f.mux).ServeHTTP(w, httptest.NewRequest(request.method, request.path, nil))
		if w.Body.String() != "app root\n" {
			t.Fatalf("%s %s: %d %q", request.method, request.path, w.Code, w.Body.String())
		}
	}
}

// Without the wrapper the mux keeps ServeMux's own answers.
func TestJSONErrorsIsOptIn(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, httptest.NewRequest("GET", "/auth/nope", nil))
	if w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}
