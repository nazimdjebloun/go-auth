package goauthtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// browsers numbers browsers, so each one has its own client IP and they do
// not share rate limits.
var browsers atomic.Uint32

// Browser calls an http.Handler the way your web app calls the API, in
// process. It keeps cookies, sends the Origin header of the app, fetches a
// CSRF token before the first write and sends it on every write, and adopts
// the replacement token a response carries, such as after sign-in. Each
// Browser has its own cookies and client IP.
type Browser struct {
	t       testing.TB
	auth    *goauth.Auth
	handler http.Handler
	base    *url.URL // where requests are addressed
	origin  string   // the Origin header the web app sends
	ip      string
	jar     *cookiejar.Jar
	csrf    string
	session *api.SessionResult
}

// NewBrowser returns a signed-out Browser for handler, which serves auth's
// routes, your routes or both. Requests go to the app's API URL, or its
// BaseURL when it has none, and carry the BaseURL's origin. Secure cookies
// work over an https BaseURL; nothing is sent over the network.
func NewBrowser(t testing.TB, auth *goauth.Auth, handler http.Handler) *Browser {
	t.Helper()
	browser := auth.Describe().Browser
	if browser == nil || len(browser.AllowedOrigins) == 0 {
		t.Fatal("goauthtest.NewBrowser: this instance serves no browsers (Transport is not TransportBrowser)")
	}
	address := browser.APIURL
	if address == "" {
		address = browser.AllowedOrigins[0]
	}
	base, err := url.Parse(address)
	if err != nil {
		t.Fatalf("goauthtest.NewBrowser: %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := browsers.Add(1)
	return &Browser{
		t:       t,
		auth:    auth,
		handler: handler,
		base:    base,
		origin:  browser.AllowedOrigins[0],
		ip:      fmt.Sprintf("10.%d.%d.%d", n>>16&0xff, n>>8&0xff, n&0xff),
		jar:     jar,
	}
}

// SignIn gives the browser a new session for user, the session a sign-in
// that completed every step would give, second factor included, so admin
// routes that require one accept it. It asks for no password or code, and
// returns the browser. Like CreateUser, it refuses a production instance.
func (b *Browser) SignIn(user *domain.User) *Browser {
	b.t.Helper()
	if user == nil {
		b.t.Fatal("goauthtest.Browser.SignIn: nil user")
	}
	fixtures := fixturesFor(b.t, b.auth, "Browser.SignIn")
	session, err := fixtures.SignIn(b.t.Context(), api.CreateSessionInput{UserID: user.ID, IP: b.ip, UserAgent: "goauthtest"})
	if err != nil {
		b.t.Fatalf("goauthtest.Browser.SignIn(%s): %v", user.ID, err)
	}
	r := b.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	if err := b.auth.SetSessionCookies(w, r, session); err != nil {
		b.t.Fatalf("goauthtest.Browser.SignIn(%s): %v", user.ID, err)
	}
	b.keep(w.Result())
	b.session = session
	return b
}

// Session returns the session SignIn issued, or nil.
func (b *Browser) Session() *api.SessionResult { return b.session }

// NewRequest returns the request the browser would send, with its cookies,
// Origin, client IP and, for a write, the CSRF token. Change it before Send
// to test a broken request, for example by deleting the X-CSRF-Token header.
// A string or []byte body is sent as is; any other non-nil body is sent as
// JSON.
func (b *Browser) NewRequest(method, path string, body any) *http.Request {
	b.t.Helper()
	data, isJSON := b.encode(body)
	target := b.base.ResolveReference(&url.URL{Path: strings.TrimSuffix(b.base.Path, "/") + pathOnly(path), RawQuery: query(path)})
	r := httptest.NewRequestWithContext(b.t.Context(), method, target.String(), bytes.NewReader(data))
	r.RemoteAddr = b.ip + ":40000"
	r.Header.Set("Origin", b.origin)
	if isJSON {
		r.Header.Set("Content-Type", "application/json")
	}
	if unsafe(method) {
		if b.csrf == "" {
			b.fetchCSRF()
		}
		r.Header.Set(middleware.CSRFHeaderName, b.csrf)
	}
	for _, c := range b.jar.Cookies(r.URL) {
		r.AddCookie(c)
	}
	return r
}

// Send serves r and keeps the cookies and CSRF token the response sets.
func (b *Browser) Send(r *http.Request) *Response {
	b.t.Helper()
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	res := w.Result()
	b.keep(res)
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return &Response{t: b.t, Status: res.StatusCode, Header: res.Header, Body: body}
}

// Do sends a request built by NewRequest.
func (b *Browser) Do(method, path string, body any) *Response {
	b.t.Helper()
	return b.Send(b.NewRequest(method, path, body))
}

// Expect sends a request and fails the test, showing the response body,
// unless the status is status.
func (b *Browser) Expect(method, path string, body any, status int) *Response {
	b.t.Helper()
	res := b.Do(method, path, body)
	if res.Status != status {
		b.t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.Status, status, res.Body)
	}
	return res
}

// fetchCSRF asks auth for a token bound to the browser's current session or,
// signed out, to its browser cookie, as GET /auth/csrf-token would.
func (b *Browser) fetchCSRF() {
	b.t.Helper()
	r := httptest.NewRequestWithContext(b.t.Context(), http.MethodGet, b.base.String(), nil)
	r.RemoteAddr = b.ip + ":40000"
	for _, c := range b.jar.Cookies(r.URL) {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	if err := b.auth.RotateCSRFToken(w, r); err != nil {
		b.t.Fatalf("goauthtest.Browser: fetch a CSRF token: %v", err)
	}
	b.keep(w.Result())
	if b.csrf == "" {
		b.t.Fatal("goauthtest.Browser: no CSRF token was issued")
	}
}

func (b *Browser) keep(res *http.Response) {
	b.jar.SetCookies(b.base, res.Cookies())
	if token := res.Header.Get(middleware.CSRFHeaderName); token != "" {
		b.csrf = token
	}
}

func (b *Browser) encode(body any) ([]byte, bool) {
	b.t.Helper()
	switch v := body.(type) {
	case nil:
		return nil, false
	case string:
		return []byte(v), false
	case []byte:
		return v, false
	default:
		data, err := json.Marshal(v)
		if err != nil {
			b.t.Fatalf("goauthtest.Browser: encode body: %v", err)
		}
		return data, true
	}
}

func unsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	}
	return true
}

func pathOnly(path string) string {
	p, _, _ := strings.Cut(path, "?")
	return p
}

func query(path string) string {
	_, q, _ := strings.Cut(path, "?")
	return q
}

// Response is a response the Browser received.
type Response struct {
	t      testing.TB
	Status int
	Header http.Header
	Body   []byte
}

// JSON decodes the body into v and fails the test if it cannot.
func (r *Response) JSON(v any) {
	r.t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		r.t.Fatalf("goauthtest: decode %s: %v", r.Body, err)
	}
}
