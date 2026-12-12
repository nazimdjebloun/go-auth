package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

func createAdminUser(t *testing.T, th *testHarness, email, password string) {
	t.Helper()
	sum := sha256.Sum256([]byte(password))
	hash := hex.EncodeToString(sum[:])
	user := &domain.User{
		ID:           "admin-" + email,
		Email:        email,
		PasswordHash: &hash,
		Name:         "Admin",
		Role:         domain.RoleAdmin,
		IsVerified:   true,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := th.users.Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create admin user: %v", err)
	}
}

func TestRegisterSetsCookieAndHidesToken(t *testing.T) {
	th := newTestHarness()

	body := `{"email":"alice@example.com","password":"Passw0rd!","name":"Alice"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", res.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "goauth_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected goauth_session cookie to be set")
	}
	if !sessionCookie.HttpOnly {
		t.Error("expected cookie to be HttpOnly")
	}
	if sessionCookie.Value == "" {
		t.Error("expected non-empty cookie value")
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if _, ok := resp["sessionToken"]; ok {
		t.Error("sessionToken must not appear in JSON response body")
	}
}

func TestLoginSetsCookieAndHidesToken(t *testing.T) {
	th := newTestHarness()

	regBody := `{"email":"bob@example.com","password":"Passw0rd!","name":"Bob"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	user, _ := th.users.GetByEmail(context.Background(), "bob@example.com")
	if user != nil {
		user.IsVerified = true
	}

	loginBody := `{"email":"bob@example.com","password":"Passw0rd!"}`
	req2 := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(loginBody))
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	th.handler.Login(w2, req2)

	res := w2.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "goauth_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected goauth_session cookie after login")
	}
	if sessionCookie.Value == "" {
		t.Error("expected non-empty cookie value")
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if _, ok := resp["sessionToken"]; ok {
		t.Error("sessionToken must not appear in JSON response body")
	}
}

func TestLogoutInvalidatesToken(t *testing.T) {
	th := newTestHarness()

	body := `{"email":"carol@example.com","password":"Passw0rd!","name":"Carol"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	resp := w.Result()
	var token, refreshToken string
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "goauth_session":
			token = c.Value
		case "goauth_refresh":
			refreshToken = c.Value
		}
	}
	if token == "" {
		t.Fatal("no session cookie received")
	}
	if refreshToken == "" {
		t.Fatal("no refresh cookie received")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req2.Header.Set("Content-Type", "application/json")
	req2.AddCookie(secureRequestCookie("goauth_session", token))
	session, err := th.handler.services.Session.Validate(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	req2 = req2.WithContext(httpmw.ContextWithSession(req2.Context(), session))
	w2 := httptest.NewRecorder()
	th.handler.Logout(w2, req2)

	res := w2.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}

	// Session should be invalid after logout
	_, err = th.handler.services.Session.Validate(context.Background(), token)
	if err == nil {
		t.Fatal("expected session to be invalid after logout")
	}

	// Refresh cookie should be cleared
	var refreshCleared bool
	for _, c := range res.Cookies() {
		if c.Name == "goauth_refresh" && c.MaxAge == -1 {
			refreshCleared = true
		}
	}
	if !refreshCleared {
		t.Error("expected refresh cookie to be cleared on logout")
	}
}

func TestLogoutRevocationFailureKeepsCookiesAndReturnsError(t *testing.T) {
	th := newTestHarness()
	created, err := th.handler.services.Session.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	th.sessions.deleteByIDErr = errors.New("database unavailable")

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req = req.WithContext(httpmw.ContextWithSession(req.Context(), created.Session))
	w := httptest.NewRecorder()
	th.handler.Logout(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", res.StatusCode)
	}
	if len(res.Cookies()) != 0 {
		t.Fatalf("expected no cleared cookies after failed revocation, got %+v", res.Cookies())
	}
	if _, validateErr := th.handler.services.Session.Validate(context.Background(), created.SessionToken); validateErr != nil {
		t.Fatalf("session should remain valid when revocation failed: %v", validateErr)
	}
}

func TestRefresh_SetsNewCookies(t *testing.T) {
	th := newTestHarness()

	body := `{"email":"dave@example.com","password":"Passw0rd!","name":"Dave"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	var refreshToken string
	for _, c := range w.Result().Cookies() {
		if c.Name == "goauth_refresh" {
			refreshToken = c.Value
			break
		}
	}
	if refreshToken == "" {
		t.Fatal("no refresh cookie received")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req2.AddCookie(secureRequestCookie("goauth_refresh", refreshToken))
	w2 := httptest.NewRecorder()
	th.handler.RefreshToken(w2, req2)

	res := w2.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}

	var newSessionCookie, newRefreshCookie *http.Cookie
	for _, c := range res.Cookies() {
		switch c.Name {
		case "goauth_session":
			newSessionCookie = c
		case "goauth_refresh":
			newRefreshCookie = c
		}
	}
	if newSessionCookie == nil || newSessionCookie.Value == "" {
		t.Fatal("expected new session cookie")
	}
	if newRefreshCookie == nil || newRefreshCookie.Value == "" {
		t.Fatal("expected new refresh cookie")
	}
	if newRefreshCookie.Path != "/" {
		t.Errorf("expected refresh cookie path /, got %q", newRefreshCookie.Path)
	}
	if !newRefreshCookie.HttpOnly {
		t.Error("expected refresh cookie to be HttpOnly")
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	session, ok := resp["session"].(map[string]any)
	if !ok {
		t.Fatal("expected session object in response")
	}
	if session["id"] == "" {
		t.Error("expected session id")
	}
}

func TestRefresh_NoCookie(t *testing.T) {
	th := newTestHarness()

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	w := httptest.NewRecorder()
	th.handler.RefreshToken(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}
}

func TestRefresh_InvalidToken(t *testing.T) {
	th := newTestHarness()

	req := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req.AddCookie(secureRequestCookie("goauth_refresh", "garbage"))
	w := httptest.NewRecorder()
	th.handler.RefreshToken(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	// Cookies should be cleared on error
	for _, c := range res.Cookies() {
		if c.MaxAge != -1 {
			t.Errorf("expected cookie %s to be cleared, got max-age=%d", c.Name, c.MaxAge)
		}
	}
}

func TestRefresh_ClearsCookiesOnError(t *testing.T) {
	th := newTestHarness()

	// Register and then revoke the session to make refresh fail
	body := `{"email":"frank@example.com","password":"Passw0rd!","name":"Frank"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	var refreshToken, sessionToken string
	for _, c := range w.Result().Cookies() {
		switch c.Name {
		case "goauth_refresh":
			refreshToken = c.Value
		case "goauth_session":
			sessionToken = c.Value
		}
	}
	if refreshToken == "" {
		t.Fatal("no refresh cookie received")
	}

	// Revoke the session
	if err := th.handler.services.Session.Revoke(context.Background(), sessionToken); err != nil {
		t.Fatal(err)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req2.AddCookie(secureRequestCookie("goauth_refresh", refreshToken))
	w2 := httptest.NewRecorder()
	th.handler.RefreshToken(w2, req2)

	res := w2.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	// Cookies should be cleared on error
	clearedSession := false
	clearedRefresh := false
	for _, c := range res.Cookies() {
		if c.MaxAge == -1 {
			switch c.Name {
			case "goauth_session":
				clearedSession = true
			case "goauth_refresh":
				clearedRefresh = true
			}
		}
	}
	if !clearedSession {
		t.Error("expected session cookie to be cleared")
	}
	if !clearedRefresh {
		t.Error("expected refresh cookie to be cleared")
	}
}

func TestGetMe_NoUserInContext(t *testing.T) {
	th := newTestHarness()

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	w := httptest.NewRecorder()
	th.handler.GetMe(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}
}

func TestChangeName_NoUserInContext(t *testing.T) {
	th := newTestHarness()

	req := httptest.NewRequest(http.MethodPut, "/auth/name", strings.NewReader(`{"name":"New Name"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.ChangeName(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}
}

func TestRefreshToken_ExpiredRefreshCookie(t *testing.T) {
	th := newTestHarness()

	body := `{"email":"alice@example.com","password":"Passw0rd!","name":"Alice"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.Register(w, req)

	if w.Result().StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", w.Result().StatusCode)
	}

	// Use a garbage refresh token to simulate expired/invalid
	req2 := httptest.NewRequest(http.MethodPost, "/auth/refresh", nil)
	req2.AddCookie(secureRequestCookie("goauth_refresh", "expired-garbage"))
	w2 := httptest.NewRecorder()
	th.handler.RefreshToken(w2, req2)

	res := w2.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	// Cookies should be cleared on error
	for _, c := range res.Cookies() {
		if c.MaxAge != -1 {
			t.Errorf("expected cookie %s to be cleared, got max-age=%d", c.Name, c.MaxAge)
		}
	}
}

// AdminLogin always requires a second factor when a TwoFactorService is
// wired in (unconditionally, independent of RequireEmail2FA/per-user flags —
// see AuthService.AdminLogin), so this exercises the full challenge+verify
// round trip rather than expecting a session directly from AdminLogin.
func TestAdminLogin_SetsCookieAndHidesToken(t *testing.T) {
	th := newTestHarness()
	createAdminUser(t, th, "admin@example.com", "Passw0rd!")

	body := `{"email":"admin@example.com","password":"Passw0rd!"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/admin/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.AdminLogin(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp["step"] != "two_factor" {
		t.Fatalf("expected admin login to require two-factor, got %v", resp)
	}
	for _, c := range res.Cookies() {
		if c.Name == "goauth_admin_session" {
			t.Fatal("must not set goauth_admin_session before the second factor is verified")
		}
	}
	user, ok := resp["user"].(map[string]any)
	if !ok {
		t.Fatal("expected user object in response")
	}
	if user["role"] != "admin" {
		t.Errorf("expected admin role in response, got %v", user["role"])
	}
	challengeID, _ := resp["challengeId"].(string)
	if challengeID == "" {
		t.Fatal("expected a challengeId")
	}
	var bindingCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "_goauth_admin_2fa_challenge" {
			bindingCookie = c
		}
	}
	if bindingCookie == nil {
		t.Fatal("expected a challenge binding cookie")
	}

	code := extractCode(t, th.mailer.Calls[len(th.mailer.Calls)-1].Text)
	verifyBody := `{"challengeId":"` + challengeID + `","code":"` + code + `"}`
	verifyReq := httptest.NewRequest(http.MethodPost, "/auth/2fa/verify", strings.NewReader(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.Header.Set("X-GoAuth-Session", "admin")
	verifyReq.AddCookie(bindingCookie)
	verifyW := httptest.NewRecorder()
	th.handler.VerifyTwoFactor(verifyW, verifyReq)

	verifyRes := verifyW.Result()
	if verifyRes.StatusCode != http.StatusOK {
		t.Fatalf("expected verify to succeed, got %d", verifyRes.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range verifyRes.Cookies() {
		if c.Name == "goauth_admin_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected goauth_admin_session cookie after completing admin two-factor verification")
	}
	if sessionCookie.Value == "" {
		t.Error("expected non-empty cookie value")
	}

	var verifyResp map[string]any
	if err := json.NewDecoder(verifyRes.Body).Decode(&verifyResp); err != nil {
		t.Fatal(err)
	}
	if tok, ok := verifyResp["sessionToken"]; ok && tok != "" {
		t.Errorf("sessionToken must not leak in JSON response body, got %v", tok)
	}
}

func TestAdminLogin_NonAdmin_Rejected(t *testing.T) {
	th := newTestHarness()
	sum := sha256.Sum256([]byte("Passw0rd!"))
	hash := hex.EncodeToString(sum[:])
	user := &domain.User{
		ID:           "user-id",
		Email:        "user@example.com",
		PasswordHash: &hash,
		Name:         "User",
		Role:         domain.RoleUser,
		IsVerified:   true,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := th.users.Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	body := `{"email":"user@example.com","password":"Passw0rd!"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/admin/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.AdminLogin(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp["error"] != "credentials_invalid" {
		t.Errorf("expected error credentials_invalid, got %v", resp["error"])
	}

	for _, c := range res.Cookies() {
		if c.Name == "goauth_session" && c.Value != "" {
			t.Error("must not set a session cookie for rejected admin login")
		}
	}
}

func TestAdminLogin_WrongPassword(t *testing.T) {
	th := newTestHarness()
	createAdminUser(t, th, "admin@example.com", "Passw0rd!")

	body := `{"email":"admin@example.com","password":"wrongpassword"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/admin/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	th.handler.AdminLogin(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	var resp map[string]any
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp["error"] != "credentials_invalid" {
		t.Errorf("expected error credentials_invalid, got %v", resp["error"])
	}
}

// GET /auth/me carries the caller's session alongside the user, which is the
// only way a client can read the active org: PUT/DELETE /auth/orgs/active
// answer with a bare {"message"} and nothing else exposes it.
func TestGetMe_IncludesSession(t *testing.T) {
	th := newTestHarness()

	orgID, orgRole := "org-1", "admin"
	user := &domain.User{ID: "u-1", Email: "a@b.c", Role: domain.RoleAdmin}
	session := &domain.Session{
		ID: "s-1", UserID: "u-1", TokenHash: nonSecretTestValue("must", "not", "leak"),
		RefreshTokenHash: nonSecretTestValue("must", "not", "leak", "either"),
		ActiveOrgID:      &orgID, ActiveOrgRole: &orgRole,
	}

	ctx := httpmw.ContextWithUser(context.Background(), user)
	ctx = httpmw.ContextWithSession(ctx, session)

	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	th.handler.GetMe(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Session *struct {
			ID            string  `json:"id"`
			ActiveOrgID   *string `json:"activeOrgId"`
			ActiveOrgRole *string `json:"activeOrgRole"`
		} `json:"session"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding /auth/me: %v", err)
	}
	if resp.User.ID != "u-1" {
		t.Errorf("id = %q, want u-1", resp.User.ID)
	}
	if resp.Session == nil {
		t.Fatal("no session in the /auth/me payload")
	}
	if resp.Session.ActiveOrgID == nil || *resp.Session.ActiveOrgID != orgID {
		t.Errorf("activeOrgId = %v, want %q", resp.Session.ActiveOrgID, orgID)
	}
	if resp.Session.ActiveOrgRole == nil || *resp.Session.ActiveOrgRole != orgRole {
		t.Errorf("activeOrgRole = %v, want %q", resp.Session.ActiveOrgRole, orgRole)
	}

	// Session carries three token hashes. All are json:"-", and this endpoint
	// is the one place the struct is handed to an untrusted reader.
	if body := w.Body.String(); strings.Contains(body, "must-not-leak") {
		t.Errorf("a token hash reached the /auth/me body: %s", body)
	}
}

// A caller with no session in context (there is no such path through
// AuthMiddleware today) must still get a well-formed user rather than a nil
// dereference or a null session field.
func TestGetMe_OmitsSessionWhenAbsent(t *testing.T) {
	th := newTestHarness()

	user := &domain.User{ID: "u-1", Email: "a@b.c", Role: domain.RoleUser}
	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil).
		WithContext(httpmw.ContextWithUser(context.Background(), user))
	w := httptest.NewRecorder()
	th.handler.GetMe(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), `"session"`) {
		t.Errorf("session should be omitted entirely, got %s", w.Body.String())
	}
}

func TestGetCSRFToken_JSONAndNoStore(t *testing.T) {
	th := newTestHarness()
	req := httptest.NewRequest("GET", "/auth/csrf-token", nil).WithContext(httpmw.ContextWithCSRFToken(context.Background(), "tok.sig"))
	w := httptest.NewRecorder()
	th.handler.GetCSRFToken(w, req)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("bootstrap: %d %v", w.Code, w.Header())
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["token"] != "tok.sig" {
		t.Fatal("missing token")
	}
}
func TestGetCSRFToken_MissingMiddlewareFailsClosed(t *testing.T) {
	th := newTestHarness()
	w := httptest.NewRecorder()
	th.handler.GetCSRFToken(w, httptest.NewRequest("GET", "/auth/csrf-token", nil))
	if w.Code != 500 {
		t.Fatalf("status=%d", w.Code)
	}
}
