package goauth

import (
	"encoding/json"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

// Routes renamed to the {entity}ID convention still reach their handlers with
// the identifier from the URL.
func TestRenamedPathParametersReachTheirHandlers(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)

	other, err := f.a.Trusted().Session.Create(t.Context(), api.CreateSessionInput{UserID: f.admin.UserID})
	if err != nil {
		t.Fatal(err)
	}
	f.request(t, "DELETE", "/auth/sessions/"+other.Session.ID, "", f.token, 200)
	f.request(t, "GET", "/auth/me", "", other.SessionToken, 401)

	var invite struct {
		ID string `json:"id"`
	}
	w := f.request(t, "POST", "/admin/invites", `{"email":"invitee@example.com"}`, f.token, 201)
	if err := json.Unmarshal(w.Body.Bytes(), &invite); err != nil || invite.ID == "" {
		t.Fatalf("create invite: %s", w.Body.String())
	}
	f.request(t, "POST", "/admin/invites/"+invite.ID+"/resend", "", f.token, 200)
	f.request(t, "POST", "/admin/invites/"+invite.ID+"/revoke", "", f.token, 200)
	f.request(t, "POST", "/admin/invites/"+invite.ID+"/delete", "", f.token, 200)
}
