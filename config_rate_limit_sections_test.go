package goauth

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/ratelimitpolicy"
	"github.com/nazimdjebloun/go-auth/internal/routes"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// Setting a Default and one route used to replace the whole table, so login
// fell from 5 a minute to the new Default. Routes now merge over it.
func TestRateLimitRoutesMergeOverTheBuiltInTable(t *testing.T) {
	widgets := ratelimit.Rate{Requests: 2, Window: time.Minute}
	cfg, err := NewConfig(minimalOpts(WithRateLimit(RateLimitConfig{
		Default: ratelimit.Rate{Requests: 100, Window: time.Minute},
		Routes:  map[string]ratelimit.Rate{"POST /widgets": widgets},
	}))...)
	if err != nil {
		t.Fatal(err)
	}
	builtIn := ratelimitpolicy.Defaults()
	for _, route := range []string{routes.Login, routes.AdminLogin, routes.ForgotPassword} {
		if got := cfg.rateLimit.Routes[route]; got != builtIn.Routes[route] {
			t.Errorf("%s = %+v, want the built-in %+v", route, got, builtIn.Routes[route])
		}
	}
	if len(cfg.rateLimit.Routes) != len(builtIn.Routes)+1 {
		t.Errorf("routes = %d, want the %d built-in ones plus POST /widgets", len(cfg.rateLimit.Routes), len(builtIn.Routes))
	}
	if cfg.rateLimit.Routes["POST /widgets"] != widgets || cfg.rateLimit.Default.Requests != 100 {
		t.Errorf("overrides lost: widgets %+v, default %+v", cfg.rateLimit.Routes["POST /widgets"], cfg.rateLimit.Default)
	}
}

func TestRateLimitZeroValuesKeepTheDefaults(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(WithRateLimit(RateLimitConfig{}))...)
	if err != nil {
		t.Fatal(err)
	}
	builtIn := ratelimitpolicy.Defaults()
	if !cfg.httpRateLimitEnabled() || cfg.rateLimit.IPv6Subnet != 64 || cfg.rateLimit.Default != builtIn.Default ||
		len(cfg.rateLimit.Routes) != len(builtIn.Routes) {
		t.Fatalf("RateLimitConfig{} resolved to %+v", cfg.rateLimit)
	}
}

// WithRateLimit used to replace proxy settings given earlier, so the result
// depended on option order. The sections are independent now.
func TestProxyAndRateLimitDoNotDependOnOrder(t *testing.T) {
	proxy := WithProxy(ProxyConfig{TrustedIPs: []string{"10.0.0.0/8"}, IPAddressHeader: "X-Real-IP"})
	limit := WithRateLimit(RateLimitConfig{Default: ratelimit.Rate{Requests: 100, Window: time.Minute}})
	for name, opts := range map[string][]Option{"proxy first": {proxy, limit}, "rate limit first": {limit, proxy}} {
		t.Run(name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(opts...)...)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.rateLimit.TrustedIPs) != 1 || cfg.rateLimit.TrustedIPs[0] != "10.0.0.0/8" ||
				cfg.rateLimit.IPAddressHeader != "X-Real-IP" || cfg.rateLimit.Default.Requests != 100 {
				t.Fatalf("resolved %+v", cfg.rateLimit)
			}
		})
	}
}

// Each WithRateLimit call replaces the previous one, like every section.
func TestWithRateLimitReplacesThePreviousCall(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(
		WithRateLimit(RateLimitConfig{Store: fakeRateLimitStore{}}),
		WithRateLimit(RateLimitConfig{Default: ratelimit.Rate{Requests: 100, Window: time.Minute}}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.rateLimit.Store != nil || cfg.set.rateLimitStore {
		t.Fatalf("the earlier Store survived the later call: %T", cfg.rateLimit.Store)
	}
}

// Configuring only the proxy used to need WithRateLimit, which turned rate
// limiting off because Enabled was false.
func TestConfiguringTheProxyKeepsRateLimitingOn(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(WithProxy(ProxyConfig{TrustedIPs: []string{"10.0.0.1"}, IPAddressHeader: "X-Real-IP"}))...)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.httpRateLimitEnabled() || cfg.rateLimit.Routes[routes.Login] != ratelimitpolicy.Defaults().Routes[routes.Login] {
		t.Fatalf("rate limiting after WithProxy: enabled %v, login %+v", cfg.httpRateLimitEnabled(), cfg.rateLimit.Routes[routes.Login])
	}
}

func TestDisabledRateLimitingWarnsAndNamesTheField(t *testing.T) {
	var logs bytes.Buffer
	cfg, err := NewConfig(minimalOpts(WithRateLimit(RateLimitConfig{Disabled: true}), WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.httpRateLimitEnabled() {
		t.Fatal("Disabled: true left rate limiting on")
	}
	cfg.app.Database.DB = rotationDB(t)
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	if !strings.Contains(logs.String(), "rate limiting is disabled") || !strings.Contains(logs.String(), "RateLimit.Disabled") {
		t.Fatalf("missing the disabled warning naming RateLimit.Disabled:\n%s", logs.String())
	}
}

// A services-only deployment serves no HTTP, so proxy settings are inactive
// there, like BrowserConfig.
func TestProxySettingsAreInactiveInServicesTransport(t *testing.T) {
	_, err := NewConfig(
		WithTransport(TransportServices),
		WithApp(AppConfig{Name: "app", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}}),
		WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
		WithMailer(noopMailer{}),
		WithProxy(ProxyConfig{TrustedIPs: []string{"not-an-ip"}}),
	)
	if err != nil {
		t.Fatalf("inactive proxy settings were validated: %v", err)
	}
}

// The proxy decides the client IP that sessions record, so it must work with
// go-auth's own rate limiting switched off for an edge limiter.
func TestProxyDecidesTheSessionIPWithRateLimitingOff(t *testing.T) {
	db := rotationDB(t)
	a := rotationAuth(t, db, Secret{Current: newSecret}, &codeMailer{},
		WithRateLimit(RateLimitConfig{Disabled: true}),
		// httptest requests arrive from 192.0.2.1, playing the proxy.
		WithProxy(ProxyConfig{TrustedIPs: []string{"192.0.2.1"}, IPAddressHeader: "X-Real-IP"}),
	)
	const email = "proxy@example.com"
	if _, err := a.Register(context.Background(), api.RegisterInput{Email: email, Name: "Proxy", Password: "Rotation-password-1"}); err != nil {
		t.Fatal(err)
	}
	b := &rotationBrowser{cookies: map[string]*http.Cookie{}, header: http.Header{"X-Real-IP": {"203.0.113.9"}}}
	b.do(t, a, http.MethodGet, "/auth/csrf-token", "")
	if w := b.do(t, a, http.MethodPost, "/auth/login", `{"email":"`+email+`","password":"Rotation-password-1"}`); w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	// Register opens a session of its own without an address; the login is
	// the one that came through the proxy.
	rows, err := db.QueryContext(t.Context(), "SELECT ip_address FROM sessions WHERE ip_address <> ''")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			t.Fatal(err)
		}
		ips = append(ips, ip)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.9" {
		t.Fatalf("session addresses = %q, want the client address the trusted proxy forwarded", ips)
	}
}

func TestAuditSinksRequireAuditEnabled(t *testing.T) {
	_, err := NewConfig(minimalOpts(WithAudit(AuditConfig{Sinks: []audit.EventSink{recordingSink{}}}))...)
	if err == nil || !strings.Contains(err.Error(), "Audit.Sinks: requires Audit.Enabled") {
		t.Fatalf("sinks without Enabled: err = %v", err)
	}
	if _, err := NewConfig(minimalOpts(WithAudit(AuditConfig{Enabled: true, Sinks: []audit.EventSink{recordingSink{}}}))...); err != nil {
		t.Fatalf("sinks with Enabled: %v", err)
	}
}

func TestMailerAndEmailCannotBeCombined(t *testing.T) {
	smtp := WithEmail(EmailConfig{Host: "smtp.example.com", Port: 587, From: "auth@example.com"})
	_, err := NewConfig(minimalOpts(smtp)...) // minimalOpts sets WithMailer
	if err == nil || !strings.Contains(err.Error(), "Email: conflicts with WithMailer") {
		t.Fatalf("WithMailer and WithEmail: err = %v", err)
	}
	if _, err := NewConfig(minimalOpts(WithMailer(nil), smtp)...); err != nil {
		t.Fatalf("WithEmail alone: %v", err)
	}
}

// In dev an unconfigured mailer defaults to the log mailer. SMTP configured
// after NewConfig used to stay shadowed by it; now it replaces it, and it is
// no conflict, since nobody chose the log mailer.
func TestEmailAfterNewConfigReplacesTheDevLogMailer(t *testing.T) {
	cfg, err := NewConfig(
		WithApp(AppConfig{Name: "app", BaseURL: "http://localhost:3000", Environment: EnvironmentDev, Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}}),
		WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.resolved.logMailer {
		t.Fatalf("dev without a mailer resolved %T, want the log mailer", cfg.mailer)
	}
	WithEmail(EmailConfig{Host: "smtp.example.com", Port: 587, From: "auth@example.com"})(cfg)
	resolved, err := resolveConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.mailer != nil || resolved.email == nil {
		t.Fatalf("after WithEmail: mailer %T, email %v; want SMTP only", resolved.mailer, resolved.email)
	}
}

func TestDescribeReportsTheProxySection(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(
		WithRateLimit(RateLimitConfig{Disabled: true}),
		WithProxy(ProxyConfig{TrustedIPs: []string{"10.0.0.0/8"}, IPAddressHeader: "X-Real-IP"}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := cfg.Describe()
	if err != nil {
		t.Fatal(err)
	}
	if d.RateLimit.Enabled || len(d.Proxy.TrustedIPs) != 1 || d.Proxy.TrustedIPs[0] != "10.0.0.0/8" || d.Proxy.IPAddressHeader != "X-Real-IP" {
		t.Fatalf("description: rate limit %+v, proxy %+v", d.RateLimit, d.Proxy)
	}
}
