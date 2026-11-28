package middlewaretest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
	"github.com/nazimdjebloun/go-auth/middleware/middlewaretest"
)

// A handler that reads the accessors sees the identity and tenant a test
// builds, which is the whole job of this package.
func TestHandlerReadsTheContextATestBuilds(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := middleware.Actor(r.Context())
		if !ok || actor.UserID != "user-1" || actor.SessionID != "session-1" {
			t.Errorf("Actor = %+v, %v", actor, ok)
		}
		if user := middleware.User(r.Context()); user == nil || user.Email != "ada@example.com" {
			t.Errorf("User = %+v", user)
		}
		if middleware.OrgID(r.Context()) != "org-1" || middleware.OrgRole(r.Context()) != domain.OrgRoleAdmin {
			t.Errorf("org = %q %q", middleware.OrgID(r.Context()), middleware.OrgRole(r.Context()))
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ctx := middlewaretest.WithIdentity(context.Background(),
		&domain.User{ID: "user-1", Email: "ada@example.com"},
		&domain.Session{ID: "session-1", UserID: "user-1"})
	ctx = middlewaretest.WithOrg(ctx, "org-1", domain.OrgRoleAdmin)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestActorRejectsAMismatchedSession(t *testing.T) {
	ctx := middlewaretest.WithIdentity(context.Background(),
		&domain.User{ID: "user-1"}, &domain.Session{ID: "session-1", UserID: "someone-else"})
	if actor, ok := middleware.Actor(ctx); ok {
		t.Fatalf("Actor accepted a session owned by another user: %+v", actor)
	}
}
