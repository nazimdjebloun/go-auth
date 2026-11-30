package goauth

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

// Ban, unban, revoke and delete are actions, so they are POSTs, like their
// bulk forms. Revoking an invite used to be DELETE /admin/invites/{id}, while
// deleting it was DELETE /admin/invites/{id}/hard.
func TestAdminActionRoutesArePosts(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	target, err := f.a.Register(t.Context(), api.RegisterInput{Email: "target@example.com", Name: "Target", Password: "Passw0rd!"})
	if err != nil {
		t.Fatal(err)
	}
	user := "/admin/users/" + target.User.ID
	f.request(t, http.MethodPost, user+"/ban", "", f.token, http.StatusOK)
	f.request(t, http.MethodPost, user+"/unban", "", f.token, http.StatusOK)
	f.request(t, http.MethodPatch, user+"/ban", "", f.token, http.StatusMethodNotAllowed)

	invite := func(email string) string {
		w := f.request(t, http.MethodPost, "/admin/invites", `{"email":"`+email+`"}`, f.token, http.StatusCreated)
		var created struct{ ID string }
		if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == "" {
			t.Fatalf("create invite: %s (%v)", w.Body.String(), err)
		}
		return created.ID
	}
	count := func(status string) int {
		w := f.request(t, http.MethodGet, "/admin/invites/count?status="+status, "", f.token, http.StatusOK)
		var n struct{ Count int }
		if err := json.Unmarshal(w.Body.Bytes(), &n); err != nil {
			t.Fatal(err)
		}
		return n.Count
	}

	revoked := invite("revoked@example.com")
	f.request(t, http.MethodPost, "/admin/invites/"+revoked+"/revoke", "", f.token, http.StatusOK)
	if count("revoked") != 1 {
		t.Fatal("revoke did not keep the invite, marked revoked")
	}
	deleted := invite("deleted@example.com")
	f.request(t, http.MethodPost, "/admin/invites/"+deleted+"/delete", "", f.token, http.StatusOK)
	if count("pending") != 0 || count("revoked") != 1 {
		t.Fatal("delete did not remove exactly the deleted invite")
	}
	// The old DELETE routes are gone, so an old client fails loudly instead
	// of a revoke turning into a permanent delete.
	f.request(t, http.MethodDelete, "/admin/invites/"+revoked, "", f.token, http.StatusNotFound)
	f.request(t, http.MethodDelete, "/admin/invites/"+revoked+"/hard", "", f.token, http.StatusNotFound)
}

// GET /auth/sessions/all returned every session in one unbounded response;
// GET /auth/sessions pages through them.
func TestUnpaginatedSessionListIsGone(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	f.request(t, http.MethodGet, "/auth/sessions", "", f.token, http.StatusOK)
	// DELETE /auth/sessions/{sessionID} still owns the path, so GET is 405.
	f.request(t, http.MethodGet, "/auth/sessions/all", "", f.token, http.StatusMethodNotAllowed)
}
