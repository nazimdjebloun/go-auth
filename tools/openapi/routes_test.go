package openapi

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
	"github.com/nazimdjebloun/go-auth/middleware"
	"github.com/nazimdjebloun/go-auth/routes"
)

const (
	password    = goauthtest.Password
	newPassword = "harness-password-2"
)

// TestEveryRoute drives every built-in route through its successful path, and
// some through their common failures, then checks the shape of each response
// against testdata/shapes.json and that no route was left out.
func TestEveryRoute(t *testing.T) {
	h := newHarness(t)
	admin := h.signedInAdmin()

	h.registration()
	h.passwords()
	h.sessions()
	h.twoFactor()
	h.emailChange()
	h.accountDeletion()
	h.invites(admin)
	h.oauth(admin)
	h.adminUsers(admin)
	h.appPermissions(admin)
	h.orgs(admin)
	h.adminOrgs(admin)
	h.errors()

	h.rec.checkShapes(t)
	h.checkCoverage()
}

// checkCoverage fails for every built-in route that never answered with a
// success.
func (h *harness) checkCoverage() {
	h.t.Helper()
	for _, route := range httproutes.AllRoutes() {
		ok := false
		for status := range h.rec.shapes[route.Pattern] {
			if status < "400" {
				ok = true
			}
		}
		if !ok {
			h.t.Errorf("route %s was never exercised successfully", route.Pattern)
		}
	}
	for pattern := range h.rec.shapes {
		if strings.HasPrefix(pattern, "(unmatched)") {
			h.t.Errorf("request matched no route: %s", pattern)
		}
	}
}

// do sends a request for a route constant, which may carry a query string,
// with its path parameters filled in order, and fails unless the status is
// status.
func do(b *goauthtest.Browser, route string, params []string, body any, status int) *goauthtest.Response {
	method, path := fill(route, params)
	return b.Expect(method, path, body, status)
}

// revised is do for a route that takes the revision it changes in If-Match.
func (h *harness) revised(b *goauthtest.Browser, route string, params []string, body any, revision any, status int) *goauthtest.Response {
	h.t.Helper()
	method, path := fill(route, params)
	req := b.NewRequest(method, path, body)
	req.Header.Set("If-Match", fmt.Sprintf("%q", fmt.Sprint(revision)))
	res := b.Send(req)
	if res.Status != status {
		h.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.Status, status, res.Body)
	}
	return res
}

// fill splits a route constant into its method and path, filling the path
// parameters in order.
func fill(route string, params []string) (method, path string) {
	method, path, _ = strings.Cut(route, " ")
	for _, p := range params {
		start := strings.Index(path, "{")
		end := strings.Index(path, "}")
		path = path[:start] + url.PathEscape(p) + path[end+1:]
	}
	return method, path
}

func p(params ...string) []string { return params }

// signedInAdmin signs an administrator in through the admin login and its
// second factor, so both routes are covered, and returns a browser signed in
// as that administrator for the admin routes.
func (h *harness) signedInAdmin() *goauthtest.Browser {
	t := h.t
	user := goauthtest.CreateUser(t, h.app.Auth, goauthtest.User{Email: "admin@example.com", Admin: true})

	// The admin login runs in the admin credential context, which a request
	// selects with a header that Browser does not send.
	b := h.browser()
	send := func(route string, body any, csrf string, status int) map[string]any {
		method, path, _ := strings.Cut(route, " ")
		req := b.NewRequest(method, path, body)
		req.Header.Set(sessioncontext.Header, string(sessioncontext.Admin))
		if csrf != "" {
			req.Header.Set(middleware.CSRFHeaderName, csrf)
		}
		res := b.Send(req)
		if res.Status != status {
			t.Fatalf("%s: status %d, want %d: %s", route, res.Status, status, res.Body)
		}
		return object(t, res)
	}
	csrf := field(t, send(routes.CSRFToken, nil, "", http.StatusOK), "token")
	res := send(routes.AdminLogin, map[string]any{"email": "admin@example.com", "password": password}, csrf, http.StatusOK)
	challenge := field(t, res, "challengeId")
	send(routes.ResendTwoFactor, map[string]any{"challengeId": challenge}, csrf, http.StatusOK)
	send(routes.VerifyTwoFactor, map[string]any{"challengeId": challenge, "code": h.code("admin@example.com")}, csrf, http.StatusOK)

	return h.browser().SignIn(user)
}

func (h *harness) registration() {
	t := h.t
	b := h.browser()
	do(b, routes.Register, nil, map[string]any{"email": "reg@example.com", "password": password, "name": "Reg"}, http.StatusCreated)
	do(b, routes.ResendEmailVerification, nil, map[string]any{"email": "reg@example.com"}, http.StatusOK)
	do(b, routes.VerifyEmail, nil, map[string]any{"email": "reg@example.com", "code": h.code("reg@example.com")}, http.StatusOK)

	b = h.browser()
	do(b, routes.Login, nil, map[string]any{"email": "reg@example.com", "password": password}, http.StatusOK)
	do(b, routes.Me, nil, nil, http.StatusOK)
	do(b, routes.RefreshSession, nil, nil, http.StatusOK)
	do(b, routes.ChangeName, nil, map[string]any{"name": "Registered"}, http.StatusOK)
	do(b, routes.Logout, nil, nil, http.StatusOK)

	// An unverified account is sent to verification by the login, and by
	// /auth/me and the refresh while it holds a session.
	unverified := goauthtest.CreateUser(t, h.app.Auth, goauthtest.User{Email: "unverified@example.com", Unverified: true})
	do(h.browser(), routes.Login, nil, map[string]any{"email": "unverified@example.com", "password": password}, http.StatusOK)
	b = h.browser().SignIn(unverified)
	do(b, routes.Me, nil, nil, http.StatusOK)
	do(b, routes.RefreshSession, nil, nil, http.StatusOK)
}

func (h *harness) passwords() {
	user := h.user("pw@example.com")
	b := h.browser().SignIn(user)
	do(b, routes.ChangePassword, nil, map[string]any{"oldPassword": password, "newPassword": newPassword}, http.StatusOK)

	anon := h.browser()
	do(anon, routes.ForgotPassword, nil, map[string]any{"email": "pw@example.com"}, http.StatusOK)
	do(anon, routes.ResetPassword, nil, map[string]any{"code": h.linkToken("pw@example.com"), "newPassword": password}, http.StatusOK)
}

func (h *harness) sessions() {
	t := h.t
	user := h.user("sessions@example.com")
	b := h.browser().SignIn(user)
	for range 4 {
		h.browser().SignIn(user)
	}
	list := object(t, do(b, routes.ListSessions, nil, nil, http.StatusOK))
	var others []string
	for i := range list["sessions"].([]any) {
		id := field(t, list, "sessions."+strconv.Itoa(i)+".id")
		if id != b.Session().Session.ID {
			others = append(others, id)
		}
	}
	do(b, routes.RevokeSession, p(others[0]), nil, http.StatusOK)
	do(b, routes.RevokeManySessions, nil, map[string]any{"sessionIds": others[1:3]}, http.StatusOK)
	do(b, routes.RevokeAllSessions, nil, nil, http.StatusOK)
}

func (h *harness) twoFactor() {
	t := h.t
	user := h.user("2fa@example.com")
	b := h.browser().SignIn(user)
	challenge := field(t, object(t, do(b, routes.RequestTwoFactorSettingsChallenge, nil, map[string]any{"action": "enable"}, http.StatusOK)), "challengeId")
	do(b, routes.EnableTwoFactor, nil, map[string]any{"challengeId": challenge, "code": h.code("2fa@example.com"), "password": password, "keepOtherSessions": true}, http.StatusOK)

	b = h.browser()
	res := object(t, do(b, routes.Login, nil, map[string]any{"email": "2fa@example.com", "password": password}, http.StatusOK))
	challenge = field(t, res, "challengeId")
	do(b, routes.ResendTwoFactor, nil, map[string]any{"challengeId": challenge}, http.StatusOK)
	do(b, routes.VerifyTwoFactor, nil, map[string]any{"challengeId": challenge, "code": h.code("2fa@example.com")}, http.StatusOK)

	challenge = field(t, object(t, do(b, routes.RequestTwoFactorSettingsChallenge, nil, map[string]any{"action": "disable"}, http.StatusOK)), "challengeId")
	do(b, routes.DisableTwoFactor, nil, map[string]any{"challengeId": challenge, "code": h.code("2fa@example.com"), "password": password}, http.StatusOK)
}

func (h *harness) emailChange() {
	t := h.t
	user := h.user("old@example.com")
	b := h.browser().SignIn(user)
	request := field(t, object(t, do(b, routes.RequestEmailChange, nil, map[string]any{"newEmail": "new@example.com", "password": password}, http.StatusOK)), "requestId")
	do(b, routes.CancelEmailChange, p(request), nil, http.StatusNoContent)

	request = field(t, object(t, do(b, routes.RequestEmailChange, nil, map[string]any{"newEmail": "new@example.com", "password": password}, http.StatusOK)), "requestId")
	// A resend waits out a fixed one-minute cooldown; age the request instead.
	if _, err := h.app.DB.DB.ExecContext(t.Context(), "UPDATE email_change_requests SET new_sent_at = new_sent_at - ?", time.Hour.Microseconds()); err != nil {
		t.Fatal(err)
	}
	do(b, routes.ResendEmailChange, nil, map[string]any{"requestId": request, "destination": "new"}, http.StatusOK)
	do(b, routes.ConfirmEmailChange, nil, map[string]any{
		"requestId":        request,
		"currentEmailCode": h.emailChangeCode("old@example.com", "current"),
		"newEmailCode":     h.emailChangeCode("new@example.com", "new"),
	}, http.StatusOK)
}

func (h *harness) accountDeletion() {
	// An account without a password deletes itself with a mailed code; see
	// oauth.
	b := h.browser().SignIn(h.user("delete-password@example.com"))
	do(b, routes.DeleteAccount, nil, map[string]any{"password": password}, http.StatusOK)
}

func (h *harness) invites(admin *goauthtest.Browser) {
	t := h.t
	do(admin, routes.AdminCreateInvite, nil, map[string]any{"email": "invited@example.com"}, http.StatusCreated)
	token := h.linkToken("invited@example.com")
	anon := h.browser()
	do(anon, routes.LookupInvite, nil, map[string]any{"code": token}, http.StatusOK)
	do(anon, routes.RegisterWithInvite, nil, map[string]any{"code": token, "name": "Invited", "password": password, "confirmPassword": password}, http.StatusCreated)

	single := field(t, object(t, do(admin, routes.AdminCreateInvite, nil, map[string]any{"email": "single@example.com"}, http.StatusCreated)), "id")
	do(admin, routes.AdminListInvites, nil, nil, http.StatusOK)
	do(admin, routes.AdminCountInvites, nil, nil, http.StatusOK)
	do(admin, routes.AdminResendInvite, p(single), nil, http.StatusOK)
	do(admin, routes.AdminRevokeInvite, p(single), nil, http.StatusOK)
	do(admin, routes.AdminDeleteInvite, p(single), nil, http.StatusOK)

	do(admin, routes.AdminBulkSendInvites, nil, map[string]any{"emails": []string{"bulk1@example.com", "bulk2@example.com"}}, http.StatusOK)
	list := object(t, admin.Expect(http.MethodGet, "/admin/invites?search=bulk", nil, http.StatusOK))
	ids := []string{field(t, list, "invites.0.id"), field(t, list, "invites.1.id")}
	do(admin, routes.AdminBulkResendInvites, nil, map[string]any{"inviteIds": append(ids, "00000000-0000-4000-8000-000000000000")}, http.StatusOK)
	do(admin, routes.AdminBulkRevokeInvites, nil, map[string]any{"inviteIds": ids}, http.StatusOK)
	do(admin, routes.AdminBulkDeleteInvites, nil, map[string]any{"inviteIds": ids}, http.StatusOK)
}

func (h *harness) oauth(admin *goauthtest.Browser) {
	t := h.t

	// Sign up with the provider, through the GET callback.
	b := h.oauthSignIn("oauth@example.com")
	do(b, routes.ListOAuthProviders, nil, nil, http.StatusOK)
	do(b, routes.RequestSetPassword, nil, nil, http.StatusOK)
	me := object(t, do(b, routes.Me, nil, nil, http.StatusOK))
	do(b, routes.ConfirmSetPassword, nil, map[string]any{"userId": field(t, me, "user.id"), "code": h.code("oauth@example.com"), "newPassword": password}, http.StatusOK)
	do(admin, routes.AdminGetUser, p(field(t, me, "user.id")), nil, http.StatusOK)

	// An account without a password deletes itself with a mailed code.
	b = h.oauthSignIn("oauth-delete@example.com")
	do(b, routes.RequestDeleteAccount, nil, nil, http.StatusOK)
	do(b, routes.ConfirmDeleteAccount, nil, map[string]any{"code": h.code("oauth-delete@example.com")}, http.StatusOK)

	// Sign in again through the form_post callback.
	b = h.browser()
	authURL := field(t, object(t, do(b, routes.StartOAuth, p("dev"), nil, http.StatusOK)), "url")
	form := url.Values{"code": {"oauth@example.com"}, "state": {stateOf(t, authURL)}}
	req := b.NewRequest(http.MethodPost, "/auth/oauth/dev/callback", form.Encode())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := b.Send(req); res.Status != http.StatusOK {
		t.Fatalf("POST callback: status %d: %s", res.Status, res.Body)
	}

	// Link and unlink a provider account.
	linker := h.browser().SignIn(h.user("linker@example.com"))
	authURL = field(t, object(t, do(linker, routes.LinkOAuth, p("dev"), nil, http.StatusOK)), "url")
	linker.Expect(http.MethodGet, "/auth/oauth/dev/callback?code=linker@example.com&state="+url.QueryEscape(stateOf(t, authURL)), nil, http.StatusFound)
	do(linker, routes.ListOAuthProviders, nil, nil, http.StatusOK)
	do(linker, routes.UnlinkOAuth, p("dev"), nil, http.StatusOK)

	// Accept an invitation through a provider that has not verified the
	// address, which asks for proof of it.
	do(admin, routes.AdminCreateInvite, nil, map[string]any{"email": "oauth-invited@example.com"}, http.StatusCreated)
	token := h.linkToken("oauth-invited@example.com")
	b = h.browser()
	authURL = field(t, object(t, do(b, routes.StartOAuthInvite, p("dev"), map[string]any{"inviteToken": token}, http.StatusOK)), "url")
	res := b.Expect(http.MethodGet, "/auth/oauth/dev/callback?code=unverified:oauth-invited@example.com&state="+url.QueryEscape(stateOf(t, authURL)), nil, http.StatusFound)
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	do(b, routes.VerifyOAuthInvite, nil, map[string]any{"challengeId": location.Query().Get("challengeId"), "code": h.code("oauth-invited@example.com")}, http.StatusOK)
}

// oauthSignIn signs in, or up, as email through the provider and the GET
// callback.
func (h *harness) oauthSignIn(email string) *goauthtest.Browser {
	t := h.t
	b := h.browser()
	authURL := field(t, object(t, do(b, routes.StartOAuth, p("dev"), nil, http.StatusOK)), "url")
	b.Expect(http.MethodGet, "/auth/oauth/dev/callback?code="+url.QueryEscape(email)+"&state="+url.QueryEscape(stateOf(t, authURL)), nil, http.StatusOK)
	return b
}

func (h *harness) adminUsers(admin *goauthtest.Browser) {
	t := h.t
	created := object(t, do(admin, routes.AdminCreateUser, nil, map[string]any{"email": "managed@example.com", "name": "Managed", "password": password}, http.StatusCreated))
	id := field(t, created, "id")
	managed := h.browser()
	do(managed, routes.Login, nil, map[string]any{"email": "managed@example.com", "password": password}, http.StatusOK)

	do(admin, routes.AdminListUsers, nil, nil, http.StatusOK)
	do(admin, routes.AdminCountUsers, nil, nil, http.StatusOK)
	do(admin, routes.AdminGetUser, p(id), nil, http.StatusOK)
	sessions := object(t, do(admin, routes.AdminListUserSessions, p(id), nil, http.StatusOK))
	do(admin, routes.AdminRevokeUserSession, p(id, field(t, sessions, "sessions.0.id")), nil, http.StatusOK)
	do(admin, routes.AdminRevokeAllUserSessions, p(id), nil, http.StatusOK)
	do(admin, routes.AdminListSessions, nil, nil, http.StatusOK)
	do(admin, routes.AdminCountSessions, nil, nil, http.StatusOK)
	do(admin, routes.AdminListAuditLogs, nil, nil, http.StatusOK)
	do(admin, routes.AdminCountAuditLogs, nil, nil, http.StatusOK)
	do(admin, routes.AdminListUserAuditLogs, p(id), nil, http.StatusOK)
	do(admin, routes.AdminCountUserAuditLogs, p(id), nil, http.StatusOK)
	do(admin, routes.AdminGetStats, nil, nil, http.StatusOK)
	week := "?" + url.Values{"from": {time.Now().UTC().AddDate(0, 0, -7).Format(time.RFC3339)}, "to": {time.Now().UTC().AddDate(0, 0, 1).Format(time.RFC3339)}}.Encode()
	do(admin, routes.AdminGetLoginActivity+week, nil, nil, http.StatusOK)
	do(admin, routes.AdminGetRegistrationTrend+week, nil, nil, http.StatusOK)
	do(admin, routes.AdminBanUser, p(id), nil, http.StatusOK)
	do(admin, routes.AdminUnbanUser, p(id), nil, http.StatusOK)
	do(admin, routes.AdminDeleteUser, p(id), nil, http.StatusOK)

	// The unknown ID shows how a bulk result reports an item it skipped.
	ids := []string{h.user("bulk-user1@example.com").ID, h.user("bulk-user2@example.com").ID}
	do(admin, routes.AdminBulkBanUsers, nil, map[string]any{"userIds": append(ids, "00000000-0000-4000-8000-000000000000")}, http.StatusOK)
	do(admin, routes.AdminBulkUnbanUsers, nil, map[string]any{"userIds": ids}, http.StatusOK)
	do(admin, routes.AdminBulkRevokeUserSessions, nil, map[string]any{"userIds": ids}, http.StatusOK)
	do(admin, routes.AdminBulkDeleteUsers, nil, map[string]any{"userIds": ids}, http.StatusOK)
}

func (h *harness) appPermissions(admin *goauthtest.Browser) {
	t := h.t
	user := h.user("app-access@example.com")
	do(h.browser().SignIn(user), routes.GetAppAccess, nil, nil, http.StatusOK)

	do(admin, routes.AdminListAppLibraryPermissions, nil, nil, http.StatusOK)
	do(admin, routes.AdminListAppPermissions, nil, nil, http.StatusOK)
	do(admin, routes.AdminListAppRoles, nil, nil, http.StatusOK)
	role := object(t, do(admin, routes.AdminCreateAppRole, nil, map[string]any{"slug": "auditor", "name": "Auditor", "description": "Reads reports", "permissionKeys": []string{"reports.read"}}, http.StatusCreated))
	roleID := field(t, role, "id")
	role = object(t, h.revised(admin, routes.AdminUpdateAppRole, p(roleID), map[string]any{"name": "Auditors", "description": "Reads reports", "isEnabled": true}, role["revision"], http.StatusOK))
	role = object(t, h.revised(admin, routes.AdminSetAppRolePermissions, p(roleID), map[string]any{"permissionKeys": []string{"reports.read", "billing.manage"}}, role["revision"], http.StatusOK))

	assignment := object(t, do(admin, routes.AdminGetAppUserRole, p(user.ID), nil, http.StatusOK))
	do(admin, routes.AdminSetAppUserRole, p(user.ID), map[string]any{
		"roleId":                     roleID,
		"expectedRoleRevision":       role["revision"],
		"expectedAssignmentRevision": assignment["assignmentRevision"],
	}, http.StatusOK)
	do(admin, routes.AdminGetAppUserAccess, p(user.ID), nil, http.StatusOK)

	// The older admin route assigns a role too.
	assignment = object(t, do(admin, routes.AdminGetAppUserRole, p(user.ID), nil, http.StatusOK))
	other := object(t, do(admin, routes.AdminCreateAppRole, nil, map[string]any{"slug": "billing", "name": "Billing", "permissionKeys": []string{"billing.manage"}}, http.StatusCreated))
	do(admin, routes.AdminUpdateUserRole, p(user.ID), map[string]any{
		"appRoleId":                  field(t, other, "id"),
		"expectedRoleRevision":       other["revision"],
		"expectedAssignmentRevision": assignment["assignmentRevision"],
	}, http.StatusOK)

	unused := object(t, do(admin, routes.AdminCreateAppRole, nil, map[string]any{"slug": "unused", "name": "Unused", "permissionKeys": []string{"reports.read"}}, http.StatusCreated))
	h.revised(admin, routes.AdminDeleteAppRole, p(field(t, unused, "id")), nil, unused["revision"], http.StatusNoContent)
}

func (h *harness) orgs(admin *goauthtest.Browser) {
	t := h.t
	owner := h.browser().SignIn(h.user("owner@example.com"))
	org := object(t, do(owner, routes.CreateOrg, nil, map[string]any{"name": "Acme", "slug": "acme"}, http.StatusCreated))
	orgID := field(t, org, "id")
	do(owner, routes.ListOrgs, nil, nil, http.StatusOK)
	do(owner, routes.CountOrgs, nil, nil, http.StatusOK)
	do(owner, routes.GetOrg, p(orgID), nil, http.StatusOK)
	do(owner, routes.UpdateOrg, p(orgID), map[string]any{"name": "Acme Inc"}, http.StatusOK)
	do(owner, routes.SetActiveOrg, nil, map[string]any{"orgId": orgID}, http.StatusOK)
	do(owner, routes.ClearActiveOrg, nil, nil, http.StatusOK)
	do(owner, routes.GetOrgAccess, p(orgID), nil, http.StatusOK)

	member := h.browser().SignIn(h.user("member@example.com"))
	invite := object(t, do(owner, routes.CreateOrgInvite, p(orgID), map[string]any{"email": "member@example.com", "role": "member"}, http.StatusCreated))
	do(owner, routes.ListOrgInvites, p(orgID), nil, http.StatusOK)
	do(owner, routes.CountOrgInvites, p(orgID), nil, http.StatusOK)
	do(owner, routes.ResendOrgInvite, p(orgID, field(t, invite, "id")), nil, http.StatusOK)
	do(member, routes.AcceptOrgInvite, nil, map[string]any{"code": h.linkToken("member@example.com")}, http.StatusOK)

	spare := object(t, do(owner, routes.CreateOrgInvite, p(orgID), map[string]any{"email": "spare@example.com", "role": "member"}, http.StatusCreated))
	do(owner, routes.DeleteOrgInvite, p(orgID, field(t, spare, "id")), nil, http.StatusOK)

	do(owner, routes.ListOrgMembers, p(orgID), nil, http.StatusOK)
	do(owner, routes.CountOrgMembers, p(orgID), nil, http.StatusOK)
	memberID := field(t, object(t, do(member, routes.Me, nil, nil, http.StatusOK)), "user.id")
	do(owner, routes.UpdateOrgMemberRole, p(orgID, memberID), map[string]any{"role": "admin"}, http.StatusOK)

	// Organization permission management.
	do(owner, routes.ListOrgLibraryPermissions, p(orgID), nil, http.StatusOK)
	do(owner, routes.ListOrgPermissions, p(orgID), nil, http.StatusOK)
	do(owner, routes.ListOrgRoles, p(orgID), nil, http.StatusOK)
	role := object(t, do(owner, routes.CreateOrgRole, p(orgID), map[string]any{"slug": "viewer", "name": "Viewer", "description": "Reads projects", "permissionKeys": []string{"projects.read"}}, http.StatusCreated))
	roleID := field(t, role, "id")
	role = object(t, h.revised(owner, routes.UpdateOrgRole, p(orgID, roleID), map[string]any{"name": "Viewers", "description": "Reads projects", "isEnabled": true}, role["revision"], http.StatusOK))
	role = object(t, h.revised(owner, routes.SetOrgRolePermissions, p(orgID, roleID), map[string]any{"permissionKeys": []string{"projects.read", "projects.write"}}, role["revision"], http.StatusOK))
	assignment := object(t, do(owner, routes.GetOrgMemberRole, p(orgID, memberID), nil, http.StatusOK))
	do(owner, routes.SetOrgMemberRole, p(orgID, memberID), map[string]any{
		"roleId":                     roleID,
		"expectedRoleRevision":       role["revision"],
		"expectedAssignmentRevision": assignment["assignmentRevision"],
	}, http.StatusOK)
	do(owner, routes.GetOrgMemberAccess, p(orgID, memberID), nil, http.StatusOK)
	spareRole := object(t, do(owner, routes.CreateOrgRole, p(orgID), map[string]any{"slug": "spare", "name": "Spare", "permissionKeys": []string{"projects.read"}}, http.StatusCreated))
	h.revised(owner, routes.DeleteOrgRole, p(orgID, field(t, spareRole, "id")), nil, spareRole["revision"], http.StatusNoContent)

	h.legacyOrg()

	do(member, routes.LeaveOrg, p(orgID), nil, http.StatusOK)

	leaver := h.user("removed@example.com")
	do(admin, routes.AdminAddOrgMember, p(orgID), map[string]any{"userId": leaver.ID, "role": "member"}, http.StatusCreated)
	do(owner, routes.RemoveOrgMember, p(orgID, leaver.ID), nil, http.StatusOK)

	do(owner, routes.DeleteOrg, p(orgID), nil, http.StatusOK)
}

// legacyOrg initializes the permissions of an organization created while
// they were off, by a second instance on the same database. Organizations
// created with them on start initialized.
func (h *harness) legacyOrg() {
	t := h.t
	user := h.user("legacy-owner@example.com")
	legacy := goauthtest.New(t, h.app.DB,
		goauth.WithOrganizations(goauth.OrganizationConfig{Enabled: true}),
		goauth.WithAppPermissions(appPermissions),
	)
	mux := http.NewServeMux()
	if err := legacy.Auth.Mount(mux); err != nil {
		t.Fatal(err)
	}
	created := goauthtest.NewBrowser(t, legacy.Auth, mux).SignIn(user).
		Expect(http.MethodPost, "/auth/orgs", map[string]any{"name": "Legacy", "slug": "legacy"}, http.StatusCreated)
	orgID := field(t, object(t, created), "id")
	do(h.browser().SignIn(user), routes.InitializeOrgPermissions, p(orgID), nil, http.StatusNoContent)
}

func (h *harness) adminOrgs(admin *goauthtest.Browser) {
	t := h.t
	owner := h.browser().SignIn(h.user("admin-org-owner@example.com"))
	orgID := field(t, object(t, do(owner, routes.CreateOrg, nil, map[string]any{"name": "Globex", "slug": "globex"}, http.StatusCreated)), "id")
	user := h.user("admin-org-member@example.com")

	do(admin, routes.AdminListOrgs, nil, nil, http.StatusOK)
	do(admin, routes.AdminCountOrgs, nil, nil, http.StatusOK)
	do(admin, routes.AdminGetOrg, p(orgID), nil, http.StatusOK)
	do(admin, routes.AdminAddOrgMember, p(orgID), map[string]any{"userId": user.ID, "role": "member"}, http.StatusCreated)
	do(admin, routes.AdminListOrgMembers, p(orgID), nil, http.StatusOK)
	do(admin, routes.AdminCountOrgMembers, p(orgID), nil, http.StatusOK)
	do(admin, routes.AdminUpdateOrgMemberRole, p(orgID, user.ID), map[string]any{"role": "admin"}, http.StatusOK)
	do(admin, routes.AdminListUserOrgs, p(user.ID), nil, http.StatusOK)
	do(admin, routes.AdminCountUserOrgs, p(user.ID), nil, http.StatusOK)
	do(admin, routes.AdminRemoveOrgMember, p(orgID, user.ID), nil, http.StatusOK)
	do(admin, routes.AdminDeleteOrg, p(orgID), nil, http.StatusOK)
}

// errors records the error envelope for the common failures.
func (h *harness) errors() {
	anon := h.browser()
	do(anon, routes.Me, nil, nil, http.StatusUnauthorized)
	do(anon, routes.Login, nil, map[string]any{"email": "nobody@example.com", "password": password}, http.StatusUnauthorized)
	do(anon, routes.Login, nil, `{"email":`, http.StatusBadRequest)
	user := h.browser().SignIn(h.user("plain@example.com"))
	do(user, routes.AdminListUsers, nil, nil, http.StatusForbidden)
}
