package goauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

// The invite lookup used to be GET /auth/invite/info?token=..., which put a
// live signup credential in access logs, proxy logs and browser history. The
// code now travels in the body, like the registration that consumes it.
func TestInviteLookupTakesTheCodeInTheBody(t *testing.T) {
	db := rotationDB(t)
	a := rotationAuth(t, db, Secret{Current: newSecret}, &codeMailer{},
		WithRegistration(RegistrationConfig{AllowPublic: true, EmailPassword: true, InviteSignup: true}))
	admin, err := a.Register(t.Context(), api.RegisterInput{Email: "admin@example.com", Name: "Admin", Password: "Rotation-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE users SET role = 'admin' WHERE id = ?", admin.User.ID); err != nil {
		t.Fatal(err)
	}
	invite, err := a.Services().AdminInvite.CreateInvite(t.Context(), api.CreateInviteInput{Email: "invitee@example.com", AdminID: admin.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	// CreateInvite only emails the raw code, so store a known one.
	const code = "known-invite-code-0123456789"
	sum := sha256.Sum256([]byte(code))
	if _, err := db.ExecContext(t.Context(), "UPDATE invites SET code = ? WHERE id = ?", hex.EncodeToString(sum[:]), invite.ID); err != nil {
		t.Fatal(err)
	}

	b := &rotationBrowser{cookies: map[string]*http.Cookie{}}
	b.do(t, a, http.MethodGet, "/auth/csrf-token", "")
	w := b.do(t, a, http.MethodPost, "/auth/invite/lookup", `{"code":"`+code+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("lookup: %d %s", w.Code, w.Body.String())
	}
	var found struct{ Email string }
	if err := json.Unmarshal(w.Body.Bytes(), &found); err != nil || found.Email != "invitee@example.com" {
		t.Fatalf("lookup body %s (%v)", w.Body.String(), err)
	}

	if w := b.do(t, a, http.MethodPost, "/auth/invite/lookup", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("lookup without a code: %d %s", w.Code, w.Body.String())
	}
	if w := b.do(t, a, http.MethodPost, "/auth/invite/lookup", `{"code":"wrong"}`); w.Code != http.StatusNotFound {
		t.Fatalf("lookup with an unknown code: %d %s", w.Code, w.Body.String())
	}
	if w := b.do(t, a, http.MethodGet, "/auth/invite/info?token="+code, ""); w.Code != http.StatusNotFound {
		t.Fatalf("the old query-string route still answers: %d %s", w.Code, w.Body.String())
	}
	// A POST, so the usual CSRF check applies.
	noToken := &rotationBrowser{cookies: map[string]*http.Cookie{}}
	if w := noToken.do(t, a, http.MethodPost, "/auth/invite/lookup", `{"code":"`+code+`"}`); w.Code != http.StatusForbidden {
		t.Fatalf("lookup without a CSRF token: %d %s", w.Code, w.Body.String())
	}
}
