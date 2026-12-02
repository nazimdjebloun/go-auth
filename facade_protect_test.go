package goauth

import (
	"bytes"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	perm "github.com/nazimdjebloun/go-auth/permission"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

func TestProtectMutationSecurityAndParameters(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"POST /widgets/{id}": ratelimit.Rate{Requests: 3, Window: time.Minute}}}))
	called := 0
	h := f.a.Protect("POST /widgets/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		if httpmw.User(r.Context()) == nil {
			t.Error("missing authenticated user")
		}
		if r.PathValue("id") == "" || r.Pattern != "POST /widgets/{id}" {
			t.Error("missing canonical routing context")
		}
		w.WriteHeader(204)
	}))
	f.mux.Handle("POST /widgets/{id}", h)
	// CORS preflight must not authenticate or spend the mutation's budget.
	r := httptest.NewRequest("OPTIONS", "/widgets/1", nil)
	r.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "http://localhost" || w.Header().Get("X-RateLimit-Limit") != "" {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}
	// Invalid origin and missing double-submit proof both stop before business code.
	r = httptest.NewRequest("POST", "/widgets/1", nil)
	r.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("origin: %d", w.Code)
	}
	r = httptest.NewRequest("POST", "/widgets/1", nil)
	r.Header.Set("Origin", "http://localhost")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	f.request(t, "POST", "/widgets/1", "", f.token, 204)
	f.request(t, "POST", "/widgets/2", "", f.token, 429)
	if called != 1 {
		t.Fatalf("business handler called %d times", called)
	}
}

func TestProtectCORSApplicationPolicy(t *testing.T) {
	f := newAppHTTPFixture(t, false, false,
		WithBrowser(BrowserConfig{
			AllowedOrigins: []string{"http://localhost"},
			CORS: CORSConfig{
				AllowedHeaders: []string{"Idempotency-Key"},
				ExposedHeaders: []string{"Content-Disposition"},
			},
		}),
		WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"POST /exports": ratelimit.Rate{Requests: 2, Window: time.Minute}}}),
	)
	called := 0
	protected := f.a.Protect("POST /exports", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		if r.Header.Get("Idempotency-Key") != "export-123" {
			t.Error("application header did not reach business handler")
		}
		w.Header().Set("Content-Disposition", `attachment; filename="report.csv"`)
		w.WriteHeader(http.StatusOK)
	}))
	f.mux.Handle("POST /exports", protected)
	for _, tc := range []struct {
		name, path string
		handler    http.Handler
	}{
		{name: "global CORS", path: "/exports", handler: f.a.CORS(f.mux)},
		{name: "Protect", path: "/exports", handler: protected},
		{name: "Mount", path: "/auth/login", handler: f.mux},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("OPTIONS", tc.path, nil)
			r.Header.Set("Origin", "http://localhost")
			r.Header.Set("Access-Control-Request-Method", "POST")
			r.Header.Set("Access-Control-Request-Headers", "idempotency-key, x-csrf-token")
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, r)
			if w.Code != http.StatusNoContent || called != 0 || w.Header().Get("X-RateLimit-Limit") != "" {
				t.Fatalf("preflight status=%d, business calls=%d, headers=%v", w.Code, called, w.Header())
			}
			if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Idempotency-Key") || !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "Content-Disposition") {
				t.Fatal("configured application policy missing from preflight")
			}
		})
	}
	// Preflights spend no budget. The first real request still requires CSRF.
	r := httptest.NewRequest("POST", "/exports", nil)
	r.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || called != 0 {
		t.Fatalf("missing CSRF: status=%d, business calls=%d", w.Code, called)
	}
	w = f.request(t, "POST", "/exports", "", f.token, http.StatusOK, http.Header{"Idempotency-Key": {"export-123"}})
	if w.Header().Get("Content-Disposition") == "" || !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "Content-Disposition") {
		t.Fatal("download metadata not exposed on the actual response")
	}
	f.request(t, "POST", "/exports", "", f.token, http.StatusTooManyRequests)
	if called != 1 {
		t.Fatalf("business handler calls=%d, want 1", called)
	}
}

func TestProtectCORSCustomMethodSecurity(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithBrowser(BrowserConfig{
		AllowedOrigins: []string{"http://localhost"},
		CORS:           CORSConfig{AllowedMethods: []string{"REPORT"}},
	}))
	called := 0
	f.mux.Handle("REPORT /reports", f.a.Protect("REPORT /reports", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	})))
	bootstrap := f.request(t, "GET", "/auth/csrf-token", "", f.token, http.StatusOK)
	for _, tc := range []struct {
		name, origin string
		sendCSRF     bool
		want         int
	}{
		{name: "foreign origin with valid proof", origin: "https://evil.example", sendCSRF: true, want: http.StatusForbidden},
		{name: "missing origin with valid proof", sendCSRF: true, want: http.StatusForbidden},
		{name: "missing proof", origin: "http://localhost", want: http.StatusForbidden},
		{name: "allowed", origin: "http://localhost", sendCSRF: true, want: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := called
			r := httptest.NewRequest("REPORT", "/reports", nil)
			r.Header.Set("Origin", tc.origin)
			r.AddCookie(&http.Cookie{Name: f.a.cookies.Name, Value: f.token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			for _, cookie := range bootstrap.Result().Cookies() {
				r.AddCookie(cookie)
			}
			if tc.sendCSRF {
				r.Header.Set("X-CSRF-Token", bootstrap.Header().Get("X-CSRF-Token"))
			}
			w := httptest.NewRecorder()
			f.mux.ServeHTTP(w, r)
			wantCalls := before
			if tc.want == http.StatusNoContent {
				wantCalls++
			}
			if w.Code != tc.want || called != wantCalls {
				t.Fatalf("status=%d, business calls=%d, want status=%d calls=%d: %s", w.Code, called, tc.want, wantCalls, w.Body.String())
			}
			if !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), "REPORT") && tc.origin == "http://localhost" {
				t.Fatal("custom method missing from CORS policy")
			}
		})
	}
}

func TestProtectLiveVerificationExpiryAndAuthorization(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithRegistration(RegistrationConfig{RequireEmailVerification: true}))
	h := f.a.Protect("GET /widgets/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, html.EscapeString(r.PathValue("id")))
	}))
	f.mux.Handle("GET /widgets/{id}", h)
	f.a.HandleFunc(f.mux, "GET /private-admin", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }, Admin())
	f.request(t, "GET", "/widgets/one", "", "", 401)
	id := uuid.NewString()
	now := time.Now().UTC()
	if err := f.users.Create(t.Context(), &domain.User{ID: id, Email: id + "@example.test", Role: domain.RoleUser, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	session, err := f.a.Trusted().Session.Create(t.Context(), api.CreateSessionInput{UserID: id})
	if err != nil {
		t.Fatal(err)
	}
	f.request(t, "GET", "/widgets/one", "", session.SessionToken, 403)
	if _, err := f.db.ExecContext(t.Context(), "UPDATE users SET is_verified=true WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if got := f.request(t, "GET", "/widgets/one", "", session.SessionToken, 200).Body.String(); got != "one" {
		t.Fatalf("path value: %q", got)
	}
	f.request(t, "GET", "/private-admin", "", session.SessionToken, 403)
	// A patternless transport still receives PathValue from the inner ServeMux.
	r := httptest.NewRequest("GET", "/widgets/direct", nil)
	r.Header.Set("Cookie", f.a.cookies.Name+"="+session.SessionToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "direct" {
		t.Fatalf("direct transport: %d %s", w.Code, w.Body.String())
	}
	if _, err := f.db.ExecContext(t.Context(), "UPDATE sessions SET expires_at=$1,refresh_expires_at=$2 WHERE id=$3", now.Add(-time.Hour), now.Add(-time.Hour), session.Session.ID); err != nil {
		t.Fatal(err)
	}
	f.request(t, "GET", "/widgets/one", "", session.SessionToken, 401)
}

func TestProtectRejectsInvalidSetup(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	for _, pattern := range []string{"", "POST /widgets/*", "POST /widgets/{id"} {
		t.Run(pattern, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid pattern accepted")
				}
			}()
			f.a.Protect(pattern, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		})
	}
	defer func() {
		if recover() == nil {
			t.Fatal("nil handler accepted")
		}
	}()
	f.a.Protect("GET /nil", nil)
}

func TestProtectRejectsMismatchedRoute(t *testing.T) {
	var logs bytes.Buffer
	f := newAppHTTPFixture(t, false, false, WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	h := f.a.Protect("GET /widgets/{id}", http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { t.Fatal("mismatch reached business code") }))
	// The router routes a typo'd path here; the wrapper must not answer silently.
	router := http.NewServeMux()
	router.Handle("GET /widget/{id}", h)
	for range 2 {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "/widget/one", strings.NewReader("")))
		if w.Code != 404 || w.Header().Get("Content-Type") != "application/json" || !strings.Contains(w.Body.String(), `"error":"route_not_found"`) {
			t.Fatalf("mismatch: %d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
		}
	}
	if got := strings.Count(logs.String(), "Protect pattern does not match"); got != 1 {
		t.Fatalf("mismatch logged %d times, want once:\n%s", got, logs.String())
	}
	for _, part := range []string{`pattern="GET /widgets/{id}"`, `router_pattern="GET /widget/{id}"`, "path=/widget/one"} {
		if !strings.Contains(logs.String(), part) {
			t.Errorf("mismatch log lacks %s:\n%s", part, logs.String())
		}
	}

	// A matching path with another method is ServeMux's ordinary 405, not a
	// registration bug.
	logs.Reset()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("DELETE", "/widgets/one", nil))
	if w.Code != http.StatusMethodNotAllowed || logs.Len() != 0 {
		t.Fatalf("method mismatch: %d, logs %q", w.Code, logs.String())
	}
}

func TestHandleRegistersPatternOnce(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	f.a.Handle(f.mux, "GET /items/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpmw.User(r.Context()) == nil || r.PathValue("id") != "7" || r.Pattern != "GET /items/{id}" {
			t.Error("Handle lost authentication or routing context")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	f.a.HandleFunc(f.mux, "POST /items", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	f.request(t, "GET", "/items/7", "", f.token, http.StatusNoContent)
	f.request(t, "GET", "/items/7", "", "", http.StatusUnauthorized)
	f.request(t, "POST", "/items", "", f.token, http.StatusCreated)

	for name, register := range map[string]func(){
		"nil mux":      func() { f.a.Handle(nil, "GET /nil-mux", http.NotFoundHandler()) },
		"nil handler":  func() { f.a.HandleFunc(f.mux, "GET /nil-handler", nil) },
		"duplicate":    func() { f.a.Handle(f.mux, "GET /items/{id}", http.NotFoundHandler()) },
		"invalid path": func() { f.a.Handle(f.mux, "GET /items/{id", http.NotFoundHandler()) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid registration accepted")
				}
			}()
			register()
		})
	}
}

func TestProtectOrganizationScopes(t *testing.T) {
	f := newOrgPermissionsRegressionFixture(t)
	const key = "org.tasks.write"
	svc := f.a.Trusted().OrgPermissions
	permission, err := testDeclareOrgPermission(t.Context(), t, f, testOrgDefinitionInput{Actor: f.actor, Key: key, Name: "Write tasks"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetRolePermissions(t.Context(), api.SetOrgRolePermissionsInput{Actor: f.actor, RoleID: f.role.ID, ExpectedRevision: 1, PermissionKeys: []string{key}}); err != nil {
		t.Fatal(err)
	}
	memberActor := api.OrgPermissionActor{UserID: f.memberID, OrgID: f.actor.OrgID}
	// Resolve the member's current session without putting identity into the handler.
	_, sessionUser, err := f.a.Trusted().Session.ValidateWithUser(t.Context(), f.memberToken)
	if err != nil || sessionUser.ID != f.memberID {
		t.Fatalf("member identity: %v", err)
	}
	session, err := f.a.Trusted().Session.Validate(t.Context(), f.memberToken)
	if err != nil {
		t.Fatal(err)
	}
	memberActor.SessionID = session.ID
	if err := f.a.Trusted().Org.SetActiveOrg(t.Context(), api.SetActiveOrgInput{SessionID: session.ID, UserID: f.memberID, OrgID: f.actor.OrgID}); err != nil {
		t.Fatal(err)
	}
	// A second RequireOrg would perform a redundant membership query.
	f.a.orgMemberMW = func(http.Handler) http.Handler { t.Fatal("duplicate membership middleware"); return nil }
	called := 0
	next := func(w http.ResponseWriter, r *http.Request, scope OrgScope) {
		called++
		if scope.OrgID != memberActor.OrgID || scope.UserID != memberActor.UserID || scope.Role != domain.OrgRoleMember {
			t.Fatalf("scope=%+v", scope)
		}
		if r.Pattern == "" {
			t.Fatal("missing route pattern")
		}
		w.WriteHeader(204)
	}
	pathPattern := "POST /scoped/{orgID}/tasks"
	activePattern := "POST /active-scoped/{orgID}/tasks"
	path := "/scoped/" + f.actor.OrgID + "/tasks"
	activePath := "/active-scoped/" + uuid.NewString() + "/tasks"
	f.a.HandleOrg(f.mux, pathPattern, next, OrgPermission(perm.Org(key, "", "")))
	f.a.HandleOrg(f.mux, activePattern, next, ActiveOrgPermission(perm.Org(key, "", "")))
	f.request(t, "POST", path, "", f.memberToken, 204)
	f.request(t, "POST", activePath, "", f.memberToken, 204)
	f.request(t, "POST", path, "", "", 401)
	r := httptest.NewRequest("POST", path, nil)
	r.Header.Set("Origin", "http://localhost")
	r.AddCookie(&http.Cookie{Name: f.a.cookies.Name, Value: f.memberToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("missing CSRF status=%d", w.Code)
	}
	disabled := false
	if _, err := testSetOrgPermission(t.Context(), t, f, testOrgPermissionChange{Actor: f.actor, PermissionID: permission.ID, ExpectedRevision: 1, IsEnabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	f.request(t, "POST", path, "", f.memberToken, 403)
	f.request(t, "POST", activePath, "", f.memberToken, 403)
	if called != 2 {
		t.Fatalf("business calls=%d", called)
	}
}

func TestProtectOrganizationScopesRejectInvalidSetup(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	for _, tc := range []struct {
		name  string
		build func() http.Handler
	}{
		{name: "path nil handler", build: func() http.Handler {
			return f.a.ProtectOrg("GET /orgs/{orgID}", nil, OrgPermission(perm.Org("org.tasks.read", "", "")))
		}},
		{name: "active nil handler", build: func() http.Handler {
			return f.a.ProtectOrg("GET /tasks", nil, ActiveOrgPermission(perm.Org("org.tasks.read", "", "")))
		}},
		{name: "invalid pattern", build: func() http.Handler {
			return f.a.ProtectOrg("GET /{", func(http.ResponseWriter, *http.Request, OrgScope) {}, OrgPermission(perm.Org("org.tasks.read", "", "")))
		}},
		{name: "no organization guard", build: func() http.Handler {
			return f.a.ProtectOrg("GET /orgs/{orgID}", func(http.ResponseWriter, *http.Request, OrgScope) {}, nil)
		}},
		{name: "nil guard", build: func() http.Handler {
			return f.a.Protect("GET /tasks", http.NotFoundHandler(), Admin(), nil)
		}},
		{name: "invalid role", build: func() http.Handler {
			return f.a.Protect("GET /tasks", http.NotFoundHandler(), OrgRole("superuser"))
		}},
		{name: "path and active organization mixed", build: func() http.Handler {
			return f.a.ProtectOrg("GET /orgs/{orgID}", func(http.ResponseWriter, *http.Request, OrgScope) {},
				OrgPermission(perm.Org("org.tasks.read", "", "")), ActiveOrgRole(domain.OrgRoleMember))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid setup did not panic")
				}
			}()
			tc.build()
		})
	}
}

func TestHandleAnswersPreflightWithoutWrappingTheMux(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	noop := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	// Two methods on one path, and a path Mount already owns, register their
	// OPTIONS twin once instead of panicking.
	f.a.Handle(f.mux, "GET /items/{id}", noop)
	f.a.Handle(f.mux, "DELETE /items/{id}", noop)
	f.a.Handle(f.mux, "PUT /auth/csrf-token", noop)

	for _, path := range []string{"/items/7", "/auth/csrf-token", "/auth/login"} {
		r := httptest.NewRequest("OPTIONS", path, nil)
		r.Header.Set("Origin", "http://localhost")
		r.Header.Set("Access-Control-Request-Method", "DELETE")
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "http://localhost" {
			t.Errorf("preflight %s: %d %v", path, w.Code, w.Header())
		}
	}
	// Preflights for paths go-auth did not register keep ServeMux's answer.
	r := httptest.NewRequest("OPTIONS", "/unregistered", nil)
	r.Header.Set("Origin", "http://localhost")
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("unregistered preflight: %d", w.Code)
	}

	// Wrapping the mux as well stays harmless: one Vary value per response.
	wrapped := f.a.CORS(f.mux)
	for _, path := range []string{"/auth/csrf-token", "/items/7"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Origin", "http://localhost")
		r.Header.Set("Cookie", f.a.cfg.browser.Cookies.Name+"="+f.token)
		w := httptest.NewRecorder()
		wrapped.ServeHTTP(w, r)
		if got := w.Header().Values("Vary"); len(got) != 1 || got[0] != "Origin" {
			t.Errorf("%s: Vary = %q, want exactly [Origin]", path, got)
		}
	}
}
