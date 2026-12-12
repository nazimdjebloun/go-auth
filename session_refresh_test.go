package goauth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
)

// refreshBrowser drives a real HTTP server through a cookie jar, the way a
// browser does: expired cookies disappear and Set-Cookie headers are stored.
type refreshBrowser struct {
	t      *testing.T
	f      appHTTPFixture
	server *httptest.Server
	client *http.Client
	jar    *cookiejar.Jar
	base   *url.URL
	csrf   string
	userID string
}

func newRefreshBrowser(t *testing.T, options ...Option) *refreshBrowser {
	t.Helper()
	f := newAppHTTPFixture(t, false, false, append([]Option{WithRateLimit(RateLimitConfig{Disabled: true})}, options...)...)
	server := httptest.NewServer(f.mux)
	t.Cleanup(server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.Jar = jar
	b := &refreshBrowser{t: t, f: f, server: server, client: client, jar: jar, base: base}

	email := uuid.NewString() + "@example.com"
	registered, err := f.a.Services().Auth.Register(t.Context(), api.RegisterInput{Email: email, Name: "Refresh", Password: "Passw0rd!"})
	if err != nil {
		t.Fatal(err)
	}
	b.userID = registered.User.ID
	// Registration signs in too; keep only the browser's own session.
	b.exec("DELETE FROM sessions WHERE user_id=$1", b.userID)
	b.expect(b.do("GET", "/auth/csrf-token", nil), http.StatusOK)
	b.expect(b.do("POST", "/auth/login", map[string]string{"email": email, "password": "Passw0rd!"}), http.StatusOK)
	return b
}

type refreshResponse struct {
	status  int
	body    map[string]any
	cookies []*http.Cookie
}

func (b *refreshBrowser) request(method, path string, body any) *http.Request {
	b.t.Helper()
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			b.t.Fatal(err)
		}
	}
	r, err := http.NewRequest(method, b.server.URL+path, bytes.NewReader(encoded))
	if err != nil {
		b.t.Fatal(err)
	}
	r.Header.Set("Origin", "http://localhost")
	r.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		r.Header.Set("X-CSRF-Token", b.csrf)
	}
	return r
}

func (b *refreshBrowser) send(client *http.Client, r *http.Request) refreshResponse {
	b.t.Helper()
	response, err := client.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	var decoded map[string]any
	if len(data) > 0 {
		_ = json.Unmarshal(data, &decoded)
	}
	if token, ok := decoded["token"].(string); ok && strings.HasSuffix(r.URL.Path, "/csrf-token") {
		b.csrf = token
	}
	if replacement := response.Header.Get("X-CSRF-Token"); replacement != "" {
		b.csrf = replacement
	}
	return refreshResponse{status: response.StatusCode, body: decoded, cookies: response.Cookies()}
}

// jarless returns a client that sends only the cookies a test adds itself.
func (b *refreshBrowser) jarless() *http.Client {
	return &http.Client{Transport: b.server.Client().Transport}
}

func (b *refreshBrowser) do(method, path string, body any) refreshResponse {
	b.t.Helper()
	return b.send(b.client, b.request(method, path, body))
}

func (b *refreshBrowser) expect(r refreshResponse, status int) refreshResponse {
	b.t.Helper()
	if r.status != status {
		b.t.Fatalf("status=%d want %d body=%v", r.status, status, r.body)
	}
	return r
}

func (b *refreshBrowser) cookie(name string) *http.Cookie {
	for _, c := range b.jar.Cookies(b.base) {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// expireSession moves the access-token expiry into the past and lets the jar
// drop the session cookie, as a browser does when its Max-Age (the TTL) ends.
func (b *refreshBrowser) expireSession() {
	b.t.Helper()
	b.exec("UPDATE sessions SET expires_at=$1 WHERE user_id=$2", time.Now().UTC().Add(-time.Minute), b.userID)
	b.dropCookie(b.f.a.cfg.browser.Cookies.Name)
}

func (b *refreshBrowser) dropCookie(name string) {
	b.jar.SetCookies(b.base, []*http.Cookie{{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}})
	if b.cookie(name) != nil {
		b.t.Fatalf("jar kept %s", name)
	}
}

func (b *refreshBrowser) exec(query string, args ...any) {
	b.t.Helper()
	if _, err := b.f.db.ExecContext(b.t.Context(), query, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *refreshBrowser) sessionCount() int {
	b.t.Helper()
	var n int
	if err := b.f.db.QueryRowContext(b.t.Context(), "SELECT COUNT(*) FROM sessions WHERE user_id=$1", b.userID).Scan(&n); err != nil {
		b.t.Fatal(err)
	}
	return n
}

func responseCookie(r refreshResponse, name string) *http.Cookie {
	for _, c := range r.cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestSessionRefreshResumesFromRefreshCookieAlone(t *testing.T) {
	b := newRefreshBrowser(t)
	sessionName, refreshName := b.f.a.cfg.browser.Cookies.Name, b.f.a.cfg.browser.Cookies.RefreshName
	// The refresh deadline stays fixed at sign-in; give it an hour left.
	b.exec("UPDATE sessions SET refresh_expires_at=$1 WHERE user_id=$2", time.Now().UTC().Add(time.Hour), b.userID)
	b.expireSession()

	r := b.expect(b.do("GET", "/auth/me", nil), http.StatusOK)
	if user, _ := r.body["user"].(map[string]any); user["id"] != b.userID {
		t.Fatalf("resumed the wrong identity: %v", r.body)
	}
	session, refresh := responseCookie(r, sessionName), responseCookie(r, refreshName)
	if session == nil || refresh == nil {
		t.Fatalf("refresh did not issue both cookies: %v", r.cookies)
	}
	if session.MaxAge != int(b.f.a.cfg.session.TTL.Seconds()) {
		t.Errorf("session cookie Max-Age=%d, want the TTL %v", session.MaxAge, b.f.a.cfg.session.TTL)
	}
	// The refresh cookie must not outlive the token's server-side deadline.
	if refresh.MaxAge > 3600 || refresh.MaxAge < 3590 {
		t.Errorf("refresh cookie Max-Age=%d, want about 3600 (the remaining deadline)", refresh.MaxAge)
	}
	if b.cookie(sessionName) == nil {
		t.Fatal("jar did not store the renewed session cookie")
	}
	// The renewed session authenticates on its own, without another rotation.
	if again := b.expect(b.do("GET", "/auth/me", nil), http.StatusOK); responseCookie(again, sessionName) != nil {
		t.Fatal("a valid renewed session rotated again")
	}
	if n := b.sessionCount(); n != 1 {
		t.Fatalf("sessions=%d, want 1", n)
	}
}

func TestSessionRefreshParallelRequestsShareOneRotation(t *testing.T) {
	b := newRefreshBrowser(t)
	sessionName := b.f.a.cfg.browser.Cookies.Name
	b.expireSession()
	// Every request carries the same snapshot of cookies, like the burst of
	// calls a page load fires before any response has been stored.
	snapshot := b.jar.Cookies(b.base)
	const parallel = 8
	responses := make([]refreshResponse, parallel)
	var wg sync.WaitGroup
	start := make(chan struct{})
	plain := b.jarless()
	for i := range parallel {
		r := b.request("GET", "/auth/me", nil)
		for _, c := range snapshot {
			r.AddCookie(c)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			responses[i] = b.send(plain, r)
		}()
	}
	close(start)
	wg.Wait()

	var winner *refreshResponse
	for i := range responses {
		r := &responses[i]
		if user, _ := r.body["user"].(map[string]any); r.status != http.StatusOK || user["id"] != b.userID {
			t.Errorf("parallel request %d: %d %v", i, r.status, r.body)
		}
		for _, c := range r.cookies {
			if c.MaxAge < 0 {
				t.Errorf("parallel request %d cleared %s", i, c.Name)
			}
		}
		if responseCookie(*r, sessionName) != nil {
			if winner != nil {
				t.Errorf("more than one request rotated the token")
			}
			winner = r
		}
	}
	if winner == nil {
		t.Fatal("no request rotated the token")
	}
	b.jar.SetCookies(b.base, winner.cookies)
	b.expect(b.do("GET", "/auth/me", nil), http.StatusOK)
	if n := b.sessionCount(); n != 1 {
		t.Fatalf("sessions=%d, want 1", n)
	}

	// Outside the grace window the old refresh token is a replay: the session
	// is revoked and even the winner's cookies stop working.
	b.exec("UPDATE sessions SET refresh_rotated_at=$1 WHERE user_id=$2", time.Now().UTC().Add(-time.Minute), b.userID)
	replay := b.request("GET", "/auth/me", nil)
	for _, c := range snapshot {
		replay.AddCookie(c)
	}
	if r := b.send(plain, replay); r.status != http.StatusUnauthorized {
		t.Fatalf("replayed refresh token: %d %v", r.status, r.body)
	}
	if n := b.sessionCount(); n != 0 {
		t.Fatalf("replay left %d sessions", n)
	}
	b.expect(b.do("GET", "/auth/me", nil), http.StatusUnauthorized)
}

func TestExplicitRefreshParallelKeepsCookies(t *testing.T) {
	b := newRefreshBrowser(t)
	sessionName := b.f.a.cfg.browser.Cookies.Name
	snapshot := b.jar.Cookies(b.base)
	const parallel = 5
	responses := make([]refreshResponse, parallel)
	var wg sync.WaitGroup
	start := make(chan struct{})
	plain := b.jarless()
	for i := range parallel {
		r := b.request("POST", "/auth/refresh", nil)
		for _, c := range snapshot {
			r.AddCookie(c)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			responses[i] = b.send(plain, r)
		}()
	}
	close(start)
	wg.Wait()
	rotations := 0
	var winner refreshResponse
	for i, r := range responses {
		if r.status != http.StatusOK || r.body["step"] != string(api.StepAuthenticated) {
			t.Errorf("explicit refresh %d: %d %v", i, r.status, r.body)
		}
		for _, c := range r.cookies {
			if c.MaxAge < 0 {
				t.Errorf("explicit refresh %d cleared %s", i, c.Name)
			}
		}
		if responseCookie(r, sessionName) != nil {
			rotations++
			winner = r
		}
	}
	if rotations != 1 {
		t.Fatalf("rotations=%d, want 1", rotations)
	}
	b.jar.SetCookies(b.base, winner.cookies)
	b.expect(b.do("GET", "/auth/me", nil), http.StatusOK)
}

func TestSessionRefreshKeepsIdleAndRefreshDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name   string
		column string
		value  time.Time
		code   string
	}{
		{"idle timeout", "last_active_at", time.Now().UTC().Add(-8 * 24 * time.Hour), "session_expired"},
		{"refresh deadline", "refresh_expires_at", time.Now().UTC().Add(-time.Minute), "session_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newRefreshBrowser(t)
			b.exec("UPDATE sessions SET "+tc.column+"=$1 WHERE user_id=$2", tc.value, b.userID)
			b.expireSession()
			r := b.expect(b.do("GET", "/auth/me", nil), http.StatusUnauthorized)
			if r.body["error"] != tc.code {
				t.Fatalf("error=%v, want %s", r.body["error"], tc.code)
			}
			// The dead credentials are cleared, so page gates that check for a
			// refresh cookie stop treating the browser as signed in.
			for _, name := range []string{b.f.a.cfg.browser.Cookies.Name, b.f.a.cfg.browser.Cookies.RefreshName} {
				if c := responseCookie(r, name); c == nil || c.MaxAge >= 0 {
					t.Fatalf("a rejected refresh did not clear %s: %v", name, r.cookies)
				}
			}
			if b.cookie(b.f.a.cfg.browser.Cookies.RefreshName) != nil {
				t.Fatal("jar kept the rejected refresh cookie")
			}
		})
	}
}

func TestSessionRefreshAfterSignOutStaysSignedOut(t *testing.T) {
	b := newRefreshBrowser(t)
	refreshName := b.f.a.cfg.browser.Cookies.RefreshName
	refresh := b.cookie(refreshName)
	b.expect(b.do("POST", "/auth/logout", nil), http.StatusOK)
	if b.cookie(refreshName) != nil {
		t.Fatal("logout left the refresh cookie")
	}
	// A refresh cookie kept from before sign-out cannot resume the session.
	r := b.request("GET", "/auth/me", nil)
	r.AddCookie(refresh)
	if got := b.send(b.jarless(), r); got.status != http.StatusUnauthorized || got.body["error"] != "unauthorized" {
		t.Fatalf("stale refresh cookie after sign-out: %d %v", got.status, got.body)
	}
}
