package goauth

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

// Updating an organization changes only the fields sent, which is a PATCH.
// The route used to be PUT, which promises a full replacement it never did.
func TestOrgUpdateIsAPartialPatch(t *testing.T) {
	db := rotationDB(t)
	a := rotationAuth(t, db, Secret{Current: newSecret}, &codeMailer{},
		WithOrganizations(OrganizationConfig{Enabled: true}))
	if _, err := a.Register(t.Context(), api.RegisterInput{Email: "owner@example.com", Name: "Owner", Password: "Rotation-password-1"}); err != nil {
		t.Fatal(err)
	}
	b := &rotationBrowser{cookies: map[string]*http.Cookie{}}
	b.do(t, a, http.MethodGet, "/auth/csrf-token", "")
	if w := b.do(t, a, http.MethodPost, "/auth/login", `{"email":"owner@example.com","password":"Rotation-password-1"}`); w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	w := b.do(t, a, http.MethodPost, "/auth/orgs", `{"name":"Acme","slug":"acme"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create org: %d %s", w.Code, w.Body.String())
	}
	var org struct{ ID, Name, Slug string }
	if err := json.Unmarshal(w.Body.Bytes(), &org); err != nil || org.ID == "" {
		t.Fatalf("create org body %s (%v)", w.Body.String(), err)
	}

	w = b.do(t, a, http.MethodPatch, "/auth/orgs/"+org.ID, `{"name":"Acme Inc"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH org: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &org); err != nil || org.Name != "Acme Inc" || org.Slug != "acme" {
		t.Fatalf("PATCH changed more than the name: %s (%v)", w.Body.String(), err)
	}
	if w := b.do(t, a, http.MethodPut, "/auth/orgs/"+org.ID, `{"name":"Old"}`); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT org still answers: %d %s", w.Code, w.Body.String())
	}
}
