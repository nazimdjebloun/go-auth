package httpmw

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/ratelimitpolicy"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

func TestExtractIP_RemoteAddr(t *testing.T) {
	cfg := &ratelimitpolicy.Config{IPv6Subnet: 64}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:34567"
	ip := extractIP(r, cfg)
	if ip != "192.168.1.1" {
		t.Errorf("expected 192.168.1.1, got %s", ip)
	}
}

// TestExtractIP_XForwardedFor_TakesRightmostUntrustedHop replaces an earlier
// test that asserted the *leftmost* entry. Leftmost is the entry the client
// itself can write: with an appending proxy (nginx's
// proxy_add_x_forwarded_for, every CDN), a client that opens with
// "X-Forwarded-For: <anything>" prepends a hop of its own choosing, so
// reading leftmost lets it pick its own rate-limit key — a bypass and an
// unbounded key space at once. The rightmost hop not in TrustedIPs is the
// closest thing to a real client address: everything past it was written by
// infrastructure we trust.
func TestExtractIP_XForwardedFor_TakesRightmostUntrustedHop(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"192.168.1.1", "10.0.0.0/8"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:34567"
	// 203.0.113.7 is the real client; 10.0.0.x are our own proxies.
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1, 10.0.0.2")
	ip := extractIP(r, cfg)
	if ip != "203.0.113.7" {
		t.Errorf("expected 203.0.113.7, got %s", ip)
	}
}

func TestExtractIP_XForwardedFor_IgnoresClientPrependedHop(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"192.168.1.1"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:34567"
	// The trusted proxy appended what it saw (198.51.100.4); everything to
	// the left of that is the client's own invention.
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.4")
	ip := extractIP(r, cfg)
	if ip != "198.51.100.4" {
		t.Errorf("expected the proxy-observed address 198.51.100.4, got %s — a client-prepended hop was used as the key", ip)
	}
}

// TestExtractIP_UnparseableHeaderFallsBackToPeer closes a hole that survived
// the route-pattern fix: extractIP used to return whatever it couldn't parse,
// verbatim. Behind a proxy that forwards the header without validating it,
// that put arbitrary client-chosen bytes straight into the map key — a fresh
// counter per request, and unbounded key material, from a single IP.
func TestExtractIP_UnparseableHeaderFallsBackToPeer(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"192.168.1.1"},
	}
	for _, junk := range []string{
		strings.Repeat("A", 4096),
		"not-an-ip",
		"999.999.999.999",
		"; drop",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.168.1.1:34567"
		r.Header.Set("X-Forwarded-For", junk)
		if ip := extractIP(r, cfg); ip != "192.168.1.1" {
			t.Errorf("junk header %.20q: expected fallback to the peer address, got %q", junk, ip)
		}
	}
}

// TestExtractIP_AllHopsTrustedFallsBackToPeer covers a header whose every
// entry is one of our own proxies: it names no client, so the transport
// address is the only honest answer.
func TestExtractIP_AllHopsTrustedFallsBackToPeer(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"10.0.0.0/8"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:34567"
	r.Header.Set("X-Forwarded-For", "10.0.0.1, 10.0.0.2")
	if ip := extractIP(r, cfg); ip != "10.0.0.5" {
		t.Errorf("expected fallback to RemoteAddr, got %s", ip)
	}
}

func TestExtractIP_XForwardedFor_NotSpoofableWithoutConfig(t *testing.T) {
	cfg := &ratelimitpolicy.Config{IPv6Subnet: 64}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	r.RemoteAddr = "192.0.2.1:1234"
	ip := extractIP(r, cfg)
	if ip != "192.0.2.1" {
		t.Errorf("expected 192.0.2.1 (RemoteAddr), got %s", ip)
	}
}

func TestExtractIP_XRealIP(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Real-IP",
		TrustedIPs:      []string{"192.168.1.1"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:34567"
	r.Header.Set("X-Real-IP", "10.0.0.5")
	ip := extractIP(r, cfg)
	if ip != "10.0.0.5" {
		t.Errorf("expected 10.0.0.5, got %s", ip)
	}
}

func TestExtractIP_CustomHeader(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "CF-Connecting-IP",
		TrustedIPs:      []string{"192.168.1.1"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.1.1:34567"
	r.Header.Set("CF-Connecting-IP", "203.0.113.1")
	ip := extractIP(r, cfg)
	if ip != "203.0.113.1" {
		t.Errorf("expected 203.0.113.1, got %s", ip)
	}
}

func TestExtractIP_HeaderIgnoredForUntrustedPeer(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"10.0.0.99"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.50:1234"
	// Untrusted peer spoofing a TrustedIPs value via the header.
	r.Header.Set("X-Forwarded-For", "10.0.0.99")
	ip := extractIP(r, cfg)
	if ip != "192.0.2.50" {
		t.Errorf("expected 192.0.2.50 (RemoteAddr), got %s", ip)
	}
}

func TestExtractIP_PriorityCustomHeader(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		IPv6Subnet:      64,
		IPAddressHeader: "CF-Connecting-IP",
		TrustedIPs:      []string{"192.168.1.1"},
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "203.0.113.1")
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	r.RemoteAddr = "192.168.1.1:34567"
	ip := extractIP(r, cfg)
	if ip != "203.0.113.1" {
		t.Errorf("expected 203.0.113.1 (custom header), got %s", ip)
	}
}

func TestRateLimit_SpoofedHeaderCannotBypass(t *testing.T) {
	cfg := &ratelimitpolicy.Config{
		Enabled:         true,
		IPv6Subnet:      64,
		IPAddressHeader: "X-Forwarded-For",
		TrustedIPs:      []string{"10.0.0.99"},
		Default:         ratelimit.Rate{Requests: 2, Window: time.Minute},
	}
	rl := RateLimit(cfg)

	var calls int
	var last *httptest.ResponseRecorder
	h := rl(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("POST", "/auth/login", nil)
		req.RemoteAddr = "192.0.2.50:1234"
		req.Header.Set("X-Forwarded-For", "10.0.0.99")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		last = rec
	}

	if calls != 2 {
		t.Errorf("expected 2 allowed requests before limiting, got %d", calls)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 on third request, got %d", last.Code)
	}
}

type failingStore struct{}

func (failingStore) Allow(context.Context, string, ratelimit.Rate) (ratelimit.Result, error) {
	return ratelimit.Result{}, errors.New("store down")
}

func TestRateLimit_StoreErrorLogsStructured(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := &ratelimitpolicy.Config{
		Enabled:    true,
		IPv6Subnet: 64,
		Store:      failingStore{},
		Default:    ratelimit.Rate{Requests: 2, Window: time.Minute},
		Logger:     logger,
	}
	rl := RateLimit(cfg)

	req := httptest.NewRequest("POST", "/auth/login", nil)
	req.RemoteAddr = "192.0.2.50:1234"
	rec := httptest.NewRecorder()
	rl(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("a store failure let the request through")
	})).ServeHTTP(rec, req)

	// 503, not 429: the server failed, the client did not send too fast.
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "60" ||
		!strings.Contains(rec.Body.String(), `"rate_limit_unavailable"`) {
		t.Fatalf("store error answered %d, Retry-After %q, body %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	out := buf.String()
	for _, want := range []string{"rate limit store error", "method=POST", "path=/auth/login", "ip=192.0.2.50"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}

func TestExtractIP_IPv6Subnet(t *testing.T) {
	cfg := &ratelimitpolicy.Config{IPv6Subnet: 64}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:34567"
	ip := extractIP(r, cfg)
	// /64 mask of 2001:db8::1 should be 2001:db8:0:0:0:0:0:0
	if ip != "2001:db8::" {
		t.Errorf("expected 2001:db8::, got %s", ip)
	}
}

func TestExtractIP_IPv6NoPort(t *testing.T) {
	cfg := &ratelimitpolicy.Config{IPv6Subnet: 64}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "2001:db8::1"
	ip := extractIP(r, cfg)
	if ip != "2001:db8::" {
		t.Errorf("expected 2001:db8::, got %s", ip)
	}
}

func TestNormalizeOrigin_StandardPorts(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"http://example.com", "http://example.com:80"},
		{"https://example.com", "https://example.com:443"},
		{"http://example.com:80", "http://example.com:80"},
		{"https://example.com:443", "https://example.com:443"},
		{"http://example.com:8080", "http://example.com:8080"},
	}
	for _, tt := range tests {
		got := normalizeOrigin(tt.input)
		if got != tt.want {
			t.Errorf("normalizeOrigin(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestNormalizeOrigin_TrailingSlash(t *testing.T) {
	got := normalizeOrigin("http://example.com/")
	want := "http://example.com:80"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestIsSameOrigin_Matching(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	if !isSameOrigin("http://example.com", r, nil) {
		t.Error("expected same origin match")
	}
}

func TestIsSameOrigin_DifferentScheme(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = &tls.ConnectionState{}
	if isSameOrigin("http://example.com", r, nil) {
		t.Error("expected different scheme to not match")
	}
}

func TestIsSameOrigin_DifferentHost(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	if isSameOrigin("http://evil.com", r, nil) {
		t.Error("expected different host to not match")
	}
}

func TestIsSameOrigin_BehindReverseProxyHTTPS(t *testing.T) {
	// Behind nginx/Cloudflare/ALB: r.TLS is nil but X-Forwarded-Proto is https.
	r := httptest.NewRequest("GET", "https://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = nil
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	if !isSameOrigin("https://example.com", r, []string{"192.168.1.10"}) {
		t.Error("expected X-Forwarded-Proto https to match https origin")
	}
}

func TestIsSameOrigin_BehindReverseProxyHTTP(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = nil
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("X-Forwarded-Proto", "http")
	if !isSameOrigin("http://example.com", r, []string{"192.168.1.10"}) {
		t.Error("expected X-Forwarded-Proto http to match http origin")
	}
}

func TestIsSameOrigin_ReverseProxySchemeMismatch(t *testing.T) {
	// Proxy says http, but origin says https — should not match.
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = nil
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("X-Forwarded-Proto", "http")
	if isSameOrigin("https://example.com", r, []string{"192.168.1.10"}) {
		t.Error("expected scheme mismatch to not match")
	}
}

func TestIsSameOrigin_ForwardedHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = nil
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("Forwarded", "for=192.0.2.60;proto=https;host=example.com")
	if !isSameOrigin("https://example.com", r, []string{"192.168.1.10"}) {
		t.Error("expected Forwarded proto=https to match https origin")
	}
}

func TestIsSameOrigin_XForwardedHost(t *testing.T) {
	r := httptest.NewRequest("GET", "https://api.example.com/path", nil)
	r.Host = "internal-host"
	r.TLS = nil
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "api.example.com")
	if !isSameOrigin("https://api.example.com", r, []string{"192.168.1.10"}) {
		t.Error("expected X-Forwarded-Host to be used for comparison")
	}
}

func TestIsSameOrigin_SpoofedForwardedHeader(t *testing.T) {
	// An untrusted client spoofing X-Forwarded-Proto cannot bypass the origin
	// check: with no trusted proxy the header is ignored entirely, so the
	// effective scheme stays http and the origin must still match.
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	r.TLS = nil
	r.Header.Set("X-Forwarded-Proto", "https")
	// Attacker origin is evil.com — should still fail.
	if isSameOrigin("https://evil.com", r, nil) {
		t.Error("spoofed X-Forwarded-Proto should not help attacker")
	}
}

func TestIsSameOrigin_UntrustedPeerIgnoredForForwardedHost(t *testing.T) {
	// Spoofed X-Forwarded-Host from an untrusted peer must be ignored, so the
	// comparison uses r.Host as-is and the origin does not match.
	r := httptest.NewRequest("GET", "http://api.example.com/path", nil)
	r.Host = "internal-host"
	r.TLS = nil
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "api.example.com")
	if isSameOrigin("https://api.example.com", r, nil) {
		t.Error("spoofed forwarded headers from an untrusted peer must be ignored")
	}
	if isSameOrigin("https://api.example.com", r, []string{"192.0.2.99"}) {
		t.Error("forwarded headers must only be honored when the peer is trusted")
	}
}

func TestPeerIsTrusted(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.168.1.10:34567"

	if peerIsTrusted(req, nil) {
		t.Error("empty trusted list must trust nobody")
	}
	if !peerIsTrusted(req, []string{"192.168.1.10"}) {
		t.Error("expected exact IP match to be trusted")
	}
	if !peerIsTrusted(req, []string{"192.168.0.0/16"}) {
		t.Error("expected CIDR match to be trusted")
	}
	if peerIsTrusted(req, []string{"10.0.0.0/8"}) {
		t.Error("expected non-matching CIDR to be untrusted")
	}

	req.RemoteAddr = "not-an-address"
	if peerIsTrusted(req, []string{"192.168.1.10"}) {
		t.Error("expected malformed RemoteAddr to be untrusted")
	}
}

func TestRequestSchemeHost_DirectHTTPS(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.com/path", nil)
	r.Host = "example.com"
	scheme, host := requestSchemeHost(r, nil)
	if scheme != "https" || host != "example.com" {
		t.Errorf("expected https://example.com, got %s://%s", scheme, host)
	}
}

func TestRequestSchemeHost_DirectHTTP(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "example.com"
	scheme, host := requestSchemeHost(r, nil)
	if scheme != "http" || host != "example.com" {
		t.Errorf("expected http://example.com, got %s://%s", scheme, host)
	}
}

func TestRequestSchemeHost_ProxyHTTPS(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "internal"
	r.RemoteAddr = "192.168.1.10:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "example.com")
	scheme, host := requestSchemeHost(r, []string{"192.168.1.10"})
	if scheme != "https" || host != "example.com" {
		t.Errorf("expected https://example.com, got %s://%s", scheme, host)
	}
}

func TestRequestSchemeHost_UntrustedPeerFallsBackToHost(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.com/path", nil)
	r.Host = "internal"
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "example.com")
	scheme, host := requestSchemeHost(r, []string{"192.168.1.10"})
	if scheme != "http" || host != "internal" {
		t.Errorf("expected http://internal (forwarded headers ignored), got %s://%s", scheme, host)
	}
}

func TestIsAllowed_Wildcard(t *testing.T) {
	origins := map[string]bool{"*": true}
	if !isAllowed("http://anything.com", origins) {
		t.Error("expected wildcard to allow everything")
	}
}

func TestIsAllowed_ExactMatch(t *testing.T) {
	origins := map[string]bool{"http://example.com:80": true}
	if !isAllowed("http://example.com", origins) {
		t.Error("expected matching origin to be allowed")
	}
}

func TestIsAllowed_NoMatch(t *testing.T) {
	origins := map[string]bool{"http://example.com:80": true}
	if isAllowed("http://evil.com", origins) {
		t.Error("expected non-matching origin to be blocked")
	}
}

func TestAuthMiddleware_MissingCookie(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	// A visitor who never signed in has no session to expire.
	if body["error"] != "unauthorized" || body["message"] != "Sign in required" {
		t.Fatalf("expected unauthorized sign-in prompt, got %v", body)
	}
}

func TestAuthMiddleware_ExpiredSession(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessCfg.Duration = -1 * time.Hour
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com"}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "session_expired" {
		t.Fatalf("expected session_expired, got %s", body["error"])
	}
}

func TestAuthMiddleware_InvalidToken(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, "garbage-token"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "unauthorized" {
		t.Fatalf("expected unauthorized, got %s", body["error"])
	}
}

func TestAuthMiddleware_BannedUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com", IsBanned: true}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "user_banned" {
		t.Fatalf("expected user_banned, got %s", body["error"])
	}
}

func TestAuthMiddleware_DeletedUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com"}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}
	checkTestErrors(t).noError(users.Delete(t.Context(), "user-1"))

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "unauthorized" {
		t.Fatalf("expected unauthorized, got %s", body["error"])
	}
}

func TestRequireRole_CorrectRole(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com", Role: domain.RoleAdmin}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(RequireRole(domain.RoleAdmin, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestRequireRole_WrongRole(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com", Role: domain.RoleUser}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(RequireRole(domain.RoleAdmin, nil)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	})))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "forbidden" {
		t.Fatalf("expected forbidden, got %s", body["error"])
	}
}

func TestAuthMiddleware_NoTokenRotationOnValidSession(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessCfg.Duration = 30 * time.Minute
	sessCfg.RefreshTTL = 60 * time.Minute
	sessCfg.IdleTTL = 15 * time.Minute
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com"}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "127.0.0.1",
		UserAgent: "test-agent",
	})
	rawToken, rawRefreshToken := sessResult.SessionToken, sessResult.RefreshToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := Session(r.Context())
		if s == nil {
			t.Fatal("expected session in context")
		}
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("does not rotate token on valid session", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
		req.AddCookie(secureRequestCookie(sessCfg.RefreshCookieName, rawRefreshToken))
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}

		cookies := rec.Result().Cookies()
		for _, c := range cookies {
			if c.Name == sessCfg.CookieName || c.Name == sessCfg.RefreshCookieName {
				t.Errorf("should not set new cookies on valid session, got %s", c.Name)
			}
		}
	})

	t.Run("proceeds without refresh cookie", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	})

	t.Run("concurrent requests with same token both succeed", func(t *testing.T) {
		sessResult2, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
			UserID:    user.ID,
			IP:        "127.0.0.1",
			UserAgent: "test-agent",
		})
		rawToken2, rawRefresh2 := sessResult2.SessionToken, sessResult2.RefreshToken
		if err != nil {
			t.Fatal(err)
		}

		const concurrency = 10
		results := make(chan int, concurrency)
		for range concurrency {
			go func() {
				req := httptest.NewRequest("GET", "/", nil)
				req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken2))
				req.AddCookie(secureRequestCookie(sessCfg.RefreshCookieName, rawRefresh2))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				results <- rec.Code
			}()
		}
		for range concurrency {
			code := <-results
			if code != http.StatusOK {
				t.Errorf("expected 200, got %d", code)
			}
		}
	})

	t.Run("expired session transparently refreshes via resolveSession", func(t *testing.T) {
		shortCfg := service.DefaultSessionConfig()
		shortCfg.Duration = 1 * time.Nanosecond
		shortCfg.RefreshTTL = 60 * time.Minute
		shortCfg.IdleTTL = 0
		shortSessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, shortCfg)
		shortHandler := AuthMiddleware(shortSessSvc, DefaultCookieSettings(), users, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		shortResult, err := shortSessSvc.Create(t.Context(), api.CreateSessionInput{
			UserID:    user.ID,
			IP:        "127.0.0.1",
			UserAgent: "test-agent",
		})
		rawToken3, rawRefresh3 := shortResult.SessionToken, shortResult.RefreshToken
		if err != nil {
			t.Fatal(err)
		}

		time.Sleep(2 * time.Millisecond)

		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(secureRequestCookie(shortCfg.CookieName, rawToken3))
		req.AddCookie(secureRequestCookie(shortCfg.RefreshCookieName, rawRefresh3))
		rec := httptest.NewRecorder()

		shortHandler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}

		cookies := rec.Result().Cookies()
		var hasNewSession bool
		for _, c := range cookies {
			if c.Name == shortCfg.CookieName && c.Value != rawToken3 {
				hasNewSession = true
			}
		}
		if !hasNewSession {
			t.Error("expected new session cookie after transparent refresh")
		}
	})
}

func TestWriteJSON_EncodeErrorLogsStructured(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusInternalServerError, map[string]any{"bad": make(chan int)}, logger)

	out := buf.String()
	for _, want := range []string{"level=ERROR", "failed to encode JSON response", "status=500"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}

func TestAuthMiddleware_MissingCookieLogsDebug(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, logger)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/private", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{"level=DEBUG", "auth rejected", `reason="missing session cookie"`, "method=GET", "path=/private"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}

func TestAuthMiddleware_BannedUserLogsWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	gen := &testutil.MockTokenGen{Length: 32}

	sessCfg := service.DefaultSessionConfig()
	sessSvc := service.NewSessionService(&testutil.MockTxManager{}, sessions, gen, sessCfg)

	user := &domain.User{ID: "user-1", Email: "test@example.com", IsBanned: true}
	checkTestErrors(t).noError(users.Create(t.Context(), user))

	sessResult, err := sessSvc.Create(t.Context(), api.CreateSessionInput{
		UserID:    user.ID,
		IP:        "",
		UserAgent: "",
	})
	rawToken := sessResult.SessionToken
	if err != nil {
		t.Fatal(err)
	}

	handler := AuthMiddleware(sessSvc, DefaultCookieSettings(), users, logger)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(secureRequestCookie(sessCfg.CookieName, rawToken))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{"level=WARN", "auth rejected", `reason="user banned"`, "method=GET", "path=/", "user_id=user-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}

func TestOriginCheck_RejectedOriginLogsWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	oc := OriginCheck([]string{"http://example.com"}, false, nil, logger)
	handler := oc(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("POST", "/auth/login", nil)
	req.Header.Set("Origin", "http://evil.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{"level=WARN", "csrf rejected", `reason="origin not allowed"`, "method=POST", "path=/auth/login", "origin=http://evil.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}

func TestOriginCheck_RejectedRefererLogsWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	oc := OriginCheck([]string{"http://example.com"}, false, nil, logger)
	handler := oc(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not be called")
	}))

	req := httptest.NewRequest("POST", "/auth/login", nil)
	req.Header.Set("Referer", "http://evil.com/steal")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{"level=WARN", "csrf rejected", `reason="referer not allowed"`, "method=POST", "path=/auth/login", "referer=http://evil.com/steal"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected log to contain %q, got:\n%s", want, out)
		}
	}
}
