package goauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// An application route behind Protect and an org guard reads the caller,
// its records and the resolved tenant through the middleware accessors.
func TestMiddlewareAccessorsReadTheAuthenticatedRequest(t *testing.T) {
	a := buildAuth(t, minimalOpts(WithOrganizations(OrganizationConfig{Enabled: true}))...)
	account := registerForScopedRoute(t, a, "accessors@example.com")
	org, err := a.Trusted().Org.CreateOrg(context.Background(), api.CreateOrgInput{Name: "Accessors", Slug: "accessors", OwnerID: account.User.ID})
	if err != nil {
		t.Fatal(err)
	}

	var (
		actor   api.Actor
		ok      bool
		user    *domain.User
		session *domain.Session
		orgID   string
		orgRole domain.OrgRole
	)
	handler := a.Protect("GET /orgs/{orgID}/whoami", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok = middleware.Actor(r.Context())
		user = middleware.User(r.Context())
		session = middleware.Session(r.Context())
		orgID = middleware.OrgID(r.Context())
		orgRole = middleware.OrgRole(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}), OrgRole(domain.OrgRoleMember))

	req := httptest.NewRequest(http.MethodGet, "/orgs/"+org.ID+"/whoami", nil)
	addSessionCookies(t, a, req, account)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if !ok || actor.UserID != account.User.ID || actor.SessionID != account.Session.ID {
		t.Fatalf("Actor = %+v, %v; want user %s session %s", actor, ok, account.User.ID, account.Session.ID)
	}
	if user == nil || user.ID != account.User.ID || user.Email != "accessors@example.com" {
		t.Fatalf("User = %+v", user)
	}
	if session == nil || session.ID != account.Session.ID {
		t.Fatalf("Session = %+v", session)
	}
	if orgID != org.ID || orgRole != domain.OrgRoleOwner {
		t.Fatalf("OrgID, OrgRole = %q, %q; want %q, owner", orgID, orgRole, org.ID)
	}

	if actor, ok := middleware.Actor(context.Background()); ok || actor != (api.Actor{}) {
		t.Fatalf("Actor without authentication = %+v, %v; want the zero actor and false", actor, ok)
	}
}
