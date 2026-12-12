package goauth

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
)

// Every list takes one paging rule and answers with one shape. Before, most
// lists clamped or ignored a bad value, the org lists read limit=0 as "every
// row", the role and permission lists returned 400, and a negative offset
// reached SQL, where PostgreSQL and MySQL reject it with a 500.
func TestEveryListSharesThePagingRuleAndShape(t *testing.T) {
	f := newAppHTTPFixture(t, true, false,
		WithOrganizations(OrganizationConfig{Enabled: true}),
		WithOrgPermissions(OrgPermissionsConfig{Enabled: true, EnabledManagementHTTP: true}))
	w := f.request(t, http.MethodPost, "/auth/orgs", `{"name":"Acme","slug":"acme"}`, f.token, http.StatusCreated)
	var org struct{ ID string }
	if err := json.Unmarshal(w.Body.Bytes(), &org); err != nil || org.ID == "" {
		t.Fatalf("create org: %s (%v)", w.Body.String(), err)
	}
	if _, err := f.a.Register(t.Context(), api.RegisterInput{Email: "member@example.com", Name: "Member", Password: "Passw0rd!"}); err != nil {
		t.Fatal(err)
	}
	user := "/admin/users/" + f.admin.UserID
	lists := []struct {
		path     string
		maxLimit string
	}{
		{"/auth/sessions", "100"},
		{"/auth/orgs", "100"},
		{"/auth/orgs/" + org.ID + "/members", "100"},
		{"/auth/orgs/" + org.ID + "/invites", "100"},
		{"/auth/orgs/" + org.ID + "/authorization/permissions", "100"},
		{"/auth/orgs/" + org.ID + "/authorization/roles", "100"},
		{"/admin/users", "100"},
		{"/admin/sessions", "100"},
		{user + "/sessions", "100"},
		{"/admin/audit-logs", "200"},
		{user + "/audit-logs", "200"},
		{"/admin/orgs", "100"},
		{"/admin/orgs/" + org.ID + "/members", "100"},
		{user + "/orgs", "100"},
		{"/admin/invites", "100"},
		{"/admin/authorization/permissions", "100"},
		{"/admin/authorization/roles", "100"},
	}
	for _, list := range lists {
		t.Run(list.path, func(t *testing.T) {
			w := f.request(t, http.MethodGet, list.path+"?limit=1&offset=1", "", f.token, http.StatusOK)
			var page map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page["limit"] != float64(1) || page["offset"] != float64(1) {
				t.Fatalf("response limit %v, offset %v; want the page it answered, 1 and 1: %s", page["limit"], page["offset"], w.Body.String())
			}
			w = f.request(t, http.MethodGet, list.path, "", f.token, http.StatusOK)
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if _, ok := page["limit"]; !ok || page["offset"] != float64(0) {
				t.Fatalf("the default page does not report limit and offset: %s", w.Body.String())
			}
			for _, bad := range []string{"limit=0", "limit=-1", "limit=" + list.maxLimit + "1", "limit=ten", "offset=-1", "offset=one"} {
				w := f.request(t, http.MethodGet, list.path+"?"+bad, "", f.token, http.StatusBadRequest)
				var failure struct{ Error string }
				if err := json.Unmarshal(w.Body.Bytes(), &failure); err != nil || failure.Error != "invalid_input" {
					t.Fatalf("?%s: %s, want invalid_input", bad, w.Body.String())
				}
			}
		})
	}
	// A count route counts every match, so paging does not apply to it.
	f.request(t, http.MethodGet, "/admin/orgs/count?limit=ten&offset=-1", "", f.token, http.StatusOK)
	f.request(t, http.MethodGet, "/admin/users/count?limit=ten", "", f.token, http.StatusOK)
}

// A count runs the expensive query of its list, so every list and count route
// is rate-limited. GET /auth/orgs, its count, the org member count, the
// session list and the connected-provider list used to skip the limiter.
func TestEveryListAndCountRouteIsRateLimited(t *testing.T) {
	limited := map[string]bool{}
	for _, route := range libraryRoutes() {
		limited[route.Pattern] = route.RateLimited()
	}
	for name, pattern := range declaredRoutes(t) {
		name = strings.TrimPrefix(name, "Admin")
		if (strings.HasPrefix(name, "List") || strings.HasPrefix(name, "Count")) && !limited[pattern] {
			t.Errorf("routes.%s (%s) has no rate limiter", name, pattern)
		}
	}
}
