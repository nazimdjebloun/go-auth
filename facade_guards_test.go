package goauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/permission"
)

// Guards always run after authentication, so a request without a session is
// told to sign in instead of being told it lacks permission.
func TestGuardsRunAfterAuthentication(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithOrganizations(OrganizationConfig{Enable: true}))
	now := time.Now().UTC()
	user := &domain.User{ID: uuid.NewString(), Email: "plain@example.com", Role: domain.RoleUser, IsVerified: true, CreatedAt: now, UpdatedAt: now}
	if err := f.users.Create(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	plain, err := f.a.Trusted().Session.Create(t.Context(), api.CreateSessionInput{UserID: user.ID})
	if err != nil {
		t.Fatal(err)
	}
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	f.a.HandleFunc(f.mux, "GET /guarded/admin", ok, Admin())
	f.a.HandleFunc(f.mux, "GET /guarded/report", ok, AppPermission(permission.App("app.records.read", "", "")))
	required := f.a.Require(Admin())(http.HandlerFunc(ok))
	f.mux.Handle("GET /guarded/require", required)

	code := func(w *httptest.ResponseRecorder) string {
		var body map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body["error"]
	}
	for _, path := range []string{"/guarded/admin", "/guarded/report", "/guarded/require"} {
		t.Run(path, func(t *testing.T) {
			if got := code(f.request(t, "GET", path, "", "", http.StatusUnauthorized)); got != "unauthorized" {
				t.Fatalf("no session: %s", got)
			}
			if got := code(f.request(t, "GET", path, "", plain.SessionToken, http.StatusForbidden)); got != "forbidden" {
				t.Fatalf("plain user: %s", got)
			}
			f.request(t, "GET", path, "", f.token, http.StatusNoContent)
		})
	}
}

// HandleOrg registers the route's preflight like Handle, and the handler
// receives the organization the guard authorized.
func TestHandleOrgServesPreflightAndScope(t *testing.T) {
	f := newAppHTTPFixture(t, false, false, WithOrganizations(OrganizationConfig{Enable: true}))
	org, err := f.a.Trusted().Org.CreateOrg(t.Context(), api.CreateOrgInput{OwnerID: f.admin.UserID, Name: "Org", Slug: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	f.a.HandleOrg(f.mux, "POST /orgs/{orgID}/exports", func(w http.ResponseWriter, _ *http.Request, scope OrgScope) {
		if scope.OrgID != org.ID || scope.Role != domain.OrgRoleOwner {
			t.Errorf("scope=%+v", scope)
		}
		w.WriteHeader(http.StatusNoContent)
	}, OrgRole(domain.OrgRoleAdmin))
	f.request(t, "POST", "/orgs/"+org.ID+"/exports", "", f.token, http.StatusNoContent)

	preflight := httptest.NewRequest(http.MethodOptions, "/orgs/"+org.ID+"/exports", nil)
	preflight.Header.Set("Origin", "http://localhost")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, preflight)
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "http://localhost" {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}
}
