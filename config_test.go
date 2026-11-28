package goauth

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/port"
	"github.com/nazimdjebloun/go-auth/provider/github"
	"github.com/nazimdjebloun/go-auth/provider/google"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

func validTestConfig() Config {
	cfg := Config{
		app: AppConfig{
			Name:        "Test",
			BaseURL:     "http://localhost",
			Environment: EnvironmentDev,
			Database:    DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}},
		},
		session: SessionConfig{
			TTL:             time.Hour,
			IdleTTL:         time.Hour,
			RefreshTokenTTL: time.Hour,
			TokenTTL:        time.Hour,
		},
		browser: BrowserConfig{Cookies: CookieConfig{Name: "s"}, AllowedOrigins: []string{"http://localhost"}},
		secret:  Secret{Current: "0123456789abcdef0123456789abcdef"},
	}
	cfg.applyDefaults()
	return cfg
}

func TestApplyDefaults_Valid(t *testing.T) {
	var cfg Config
	cfg.applyDefaults()
	if cfg.app.Name != "" {
		t.Error("expected empty appName after applyDefaults")
	}
	if cfg.session.TTL != 30*24*time.Hour {
		t.Errorf("expected sessionTTL 30d, got %v", cfg.session.TTL)
	}
	if cfg.session.RefreshTokenTTL != 30*24*time.Hour {
		t.Errorf("expected refreshTokenTTL 30d, got %v", cfg.session.RefreshTokenTTL)
	}
	if cfg.session.TokenTTL != 1*time.Hour {
		t.Errorf("expected tokenTTL 1h, got %v", cfg.session.TokenTTL)
	}
	if cfg.browser.Cookies.Name != "goauth_session" {
		t.Errorf("expected cookie name goauth_session, got %s", cfg.browser.Cookies.Name)
	}
	if cfg.browser.Cookies.Path != "/" {
		t.Errorf("expected cookie path /, got %s", cfg.browser.Cookies.Path)
	}
}

func TestValidate_EmptyDriver(t *testing.T) {
	cfg := validTestConfig()
	cfg.app.Database = DatabaseConfig{}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for empty driver")
	}
}

func TestValidate_NoDatabase(t *testing.T) {
	cfg := validTestConfig()
	cfg.app.Database = DatabaseConfig{Driver: DriverSQLite}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for no database URL, DB, or Pool")
	}
}

func TestValidate_WithDB(t *testing.T) {
	cfg := validTestConfig()
	cfg.applyDefaults()
	err := cfg.validate()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidate_EmptyAppName(t *testing.T) {
	cfg := validTestConfig()
	cfg.app.Name = ""
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for empty app name")
	}
}

func TestValidate_ZeroSessionTTL(t *testing.T) {
	cfg := validTestConfig()
	cfg.session.TTL = 0
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for zero SessionTTL")
	}
}

func TestValidate_IdleTTLExceedsSessionTTL(t *testing.T) {
	cfg := validTestConfig()
	cfg.session.TTL = 30 * time.Minute
	cfg.session.IdleTTL = time.Hour
	cfg.session.RefreshTokenTTL = 30 * time.Minute
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error when IdleTTL > SessionTTL")
	}
}

func TestValidate_RefreshTTLLessThanSessionTTL(t *testing.T) {
	cfg := validTestConfig()
	cfg.session.IdleTTL = 30 * time.Minute
	cfg.session.RefreshTokenTTL = 30 * time.Minute
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error when RefreshTTL < SessionTTL")
	}
}

func TestValidate_EmptyAllowedOriginsUsesBaseURL(t *testing.T) {
	cfg := validTestConfig()
	cfg.browser.AllowedOrigins = nil
	if err := cfg.validate(); err != nil {
		t.Fatalf("BaseURL's origin should satisfy the origin requirement: %v", err)
	}
	if got := cfg.resolved.origins; len(got) != 1 || got[0] != "http://localhost" {
		t.Fatalf("effective origins = %v, want [http://localhost]", got)
	}
}

func TestValidate_EmptyCookieName(t *testing.T) {
	cfg := validTestConfig()
	cfg.browser.Cookies.Name = ""
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for empty cookie name")
	}
}

func TestValidate_RequiresEmailWithMailer(t *testing.T) {
	cfg := validTestConfig()
	cfg.mailer = &mockMailer{}
	cfg.registration.EmailPassword = true
	cfg.registration.RequireEmailVerification = true
	cfg.applyDefaults()
	err := cfg.validate()
	if err != nil {
		t.Fatalf("unexpected error when Mailer is set: %v", err)
	}
}

func TestValidate_RequiresEmailMissingMailer(t *testing.T) {
	cfg := validTestConfig()
	cfg.mailer = nil
	cfg.registration.RequireEmailVerification = true
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error when RequireEmailVerification is true but Mailer and Email are nil")
	}
}

func TestValidate_WildcardOrigin(t *testing.T) {
	cfg := validTestConfig()
	cfg.browser.AllowedOrigins = []string{"*"}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error when AllowedOrigins contains *")
	}
}

func TestValidate_EmailConfig(t *testing.T) {
	tests := []struct {
		name    string
		email   EmailConfig
		wantErr string
	}{
		{
			name: "valid starttls",
			email: EmailConfig{
				From: "Auth <auth@example.com>",
				Host: "smtp.example.com",
				Port: 587,
				User: "user",
				Pass: "pass",
				TLS:  TLSStart,
			},
		},
		{
			name: "port too high",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 65536,
			},
			wantErr: "Email.Port: must be between 1 and 65535, got 65536",
		},
		{
			name: "port zero",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 0,
			},
			wantErr: "Email.Port: must be between 1 and 65535, got 0",
		},
		{
			name: "max port",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 65535,
			},
		},
		{
			name: "empty from address",
			email: EmailConfig{
				Host: "smtp.example.com",
				Port: 587,
			},
			wantErr: "Email.From: required",
		},
		{
			name: "invalid from address",
			email: EmailConfig{
				From: "not an email",
				Host: "smtp.example.com",
				Port: 587,
			},
			wantErr: "Email.From: is not a valid address",
		},
		{
			name: "partial credentials",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 587,
				User: "user",
			},
			wantErr: "Email: User and Pass must both be set or both be empty",
		},
		{
			name: "partial credentials password only",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 587,
				Pass: "x",
			},
			wantErr: "Email: User and Pass must both be set or both be empty",
		},
		{
			name: "unauthenticated smtp",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 25,
				TLS:  TLSNone,
			},
		},
		{
			name: "valid tls none",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 25,
				TLS:  TLSNone,
			},
		},
		{
			name: "valid tls implicit",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 465,
				TLS:  TLSImplicit,
			},
		},
		{
			name: "invalid tls mode",
			email: EmailConfig{
				From: "auth@example.com",
				Host: "smtp.example.com",
				Port: 587,
				TLS:  TLSMode(99),
			},
			wantErr: "Email.TLS: must be TLSStart, TLSImplicit or TLSNone, got 99",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := append(validConfigOpts(), WithEmail(tt.email))
			_, err := NewConfig(opts...)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestNewConfig_WithEmailZeroValueIsValidated(t *testing.T) {
	opts := append(validConfigOpts(), WithEmail(EmailConfig{}))
	_, err := NewConfig(opts...)
	if err == nil {
		t.Fatal("expected zero-value EmailConfig to be validated")
	}
	if !strings.Contains(err.Error(), "Email.Host: required") {
		t.Fatalf("expected host validation error, got %v", err)
	}
	if !strings.Contains(err.Error(), "Email.From: required") {
		t.Fatalf("expected from validation error, got %v", err)
	}
}

func TestNewConfig_RateLimitValidation(t *testing.T) {
	validEnabledRateLimit := func() ratelimit.Config {
		cfg := *ratelimit.DefaultRateLimitConfig()
		cfg.Enabled = true
		return cfg
	}

	tests := []struct {
		name      string
		rateLimit ratelimit.Config
		wantErr   string
		rejectErr string
	}{
		{
			name: "enabled with invalid default requests",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.Default.Requests = 0
				return cfg
			}(),
			wantErr: "Requests: must be positive",
		},
		{
			name: "enabled with invalid default window",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.Default.Window = 0
				return cfg
			}(),
			wantErr: "Window: must be positive",
		},
		{
			name: "enabled with invalid route requests",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.Routes = map[string]ratelimit.Rate{
					"POST /custom": {Requests: -1, Window: time.Minute},
				}
				return cfg
			}(),
			wantErr: "RateLimit.Routes",
		},
		{
			name: "enabled with ipv6 subnet too low",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.IPv6Subnet = 0
				return cfg
			}(),
			wantErr: "RateLimit.IPv6Subnet",
		},
		{
			name: "enabled with ipv6 subnet too high",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.IPv6Subnet = 129
				return cfg
			}(),
			wantErr: "RateLimit.IPv6Subnet",
		},
		{
			name: "enabled with valid ipv6 subnet",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.IPv6Subnet = 64
				return cfg
			}(),
			rejectErr: "RateLimit.IPv6Subnet",
		},
		{
			name: "enabled with invalid trusted ip",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.TrustedIPs = []string{"not-an-ip"}
				return cfg
			}(),
			wantErr: "RateLimit.TrustedIPs",
		},
		{
			name: "enabled with valid trusted cidr",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.TrustedIPs = []string{"10.0.0.0/8"}
				return cfg
			}(),
			rejectErr: "RateLimit.TrustedIPs",
		},
		{
			name: "enabled with valid trusted single ip",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.TrustedIPs = []string{"192.168.1.1"}
				return cfg
			}(),
			rejectErr: "RateLimit.TrustedIPs",
		},
		{
			name: "enabled with header and no trusted ips",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.IPAddressHeader = "X-Forwarded-For"
				return cfg
			}(),
			wantErr: "RateLimit.IPAddressHeader",
		},
		{
			name: "enabled with header and trusted cidr",
			rateLimit: func() ratelimit.Config {
				cfg := validEnabledRateLimit()
				cfg.IPAddressHeader = "X-Forwarded-For"
				cfg.TrustedIPs = []string{"10.0.0.0/8"}
				return cfg
			}(),
			rejectErr: "RateLimit.IPAddressHeader",
		},
		{
			name: "disabled with otherwise invalid config",
			rateLimit: ratelimit.Config{
				Enabled:    false,
				Default:    ratelimit.Rate{Requests: -1},
				IPv6Subnet: 129,
				TrustedIPs: []string{"not-an-ip"},
			},
		},
		{
			name:      "enabled default config is valid",
			rateLimit: validEnabledRateLimit(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := append(validConfigOpts(), WithRateLimit(tt.rateLimit))
			_, err := NewConfig(opts...)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				if tt.rejectErr != "" && strings.Contains(err.Error(), tt.rejectErr) {
					t.Fatalf("expected no error containing %q, got %v", tt.rejectErr, err)
				}
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// A nil Store is valid configuration; allocation belongs to Auth startup.
func TestNewConfig_RateLimitStoreIsOptional(t *testing.T) {
	cfg, err := NewConfig(append(validConfigOpts(), WithRateLimit(ratelimit.Config{
		Enabled:    true,
		Default:    ratelimit.Rate{Requests: 60, Window: time.Minute},
		IPv6Subnet: 64,
	}))...)
	if err != nil {
		t.Fatalf("expected a nil Store to be accepted, got %v", err)
	}
	if cfg.rateLimit.Store != nil {
		t.Fatal("NewConfig allocated a store before Auth startup")
	}
	if cfg.set.rateLimitStore {
		t.Error("a library-built store must not be marked consumer-owned, or Close() will leak its cleanup goroutine")
	}
}

func TestNewConfig_RateLimitRouteCanBeDisabledWithZeroRequests(t *testing.T) {
	// Rate{Requests: 0} has always meant "don't limit this route" in the
	// middleware and in the docs, but validate rejected it outright, so the
	// documented per-route opt-out was unreachable.
	if _, err := NewConfig(append(validConfigOpts(),
		WithRateLimitRoute("POST /auth/login", ratelimit.Rate{Requests: 0}),
	)...); err != nil {
		t.Fatalf("expected Rate{Requests: 0} to disable a route, got %v", err)
	}
	// The Default has no such reading — a zero there would silently disable
	// limiting on every unlisted route.
	if _, err := NewConfig(append(validConfigOpts(),
		WithRateLimitDefault(ratelimit.Rate{Requests: 0}),
	)...); err == nil {
		t.Error("expected a zero Default to be rejected")
	}
}

func TestNewConfig_RateLimitGranularOptions(t *testing.T) {
	t.Run("enabled preserves default routes", func(t *testing.T) {
		cfg, err := NewConfig(append(validConfigOpts(), WithRateLimitEnabled(true))...)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.rateLimit.Routes["POST /auth/login"]; !ok {
			t.Fatal("expected default login route to be preserved")
		}
	})

	t.Run("default override preserves routes", func(t *testing.T) {
		opts := append(validConfigOpts(),
			WithRateLimitEnabled(true),
			WithRateLimitDefault(ratelimit.Rate{Requests: 100, Window: time.Minute}),
		)
		cfg, err := NewConfig(opts...)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.rateLimit.Default.Requests != 100 || cfg.rateLimit.Default.Window != time.Minute {
			t.Fatalf("expected default override, got %+v", cfg.rateLimit.Default)
		}
		if _, ok := cfg.rateLimit.Routes["POST /auth/login"]; !ok {
			t.Fatal("expected default login route to be preserved")
		}
	})

	t.Run("route override preserves default routes", func(t *testing.T) {
		customRate := ratelimit.Rate{Requests: 5, Window: time.Minute}
		opts := append(validConfigOpts(),
			WithRateLimitEnabled(true),
			WithRateLimitRoute("POST /custom/endpoint", customRate),
		)
		cfg, err := NewConfig(opts...)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.rateLimit.Routes["POST /custom/endpoint"]; got != customRate {
			t.Fatalf("expected custom route %+v, got %+v", customRate, got)
		}
		if _, ok := cfg.rateLimit.Routes["POST /auth/login"]; !ok {
			t.Fatal("expected default login route to be preserved")
		}
	})

	t.Run("store override preserves default and routes", func(t *testing.T) {
		customStore := ratelimit.NewMemoryStore()
		cfg, err := NewConfig(append(validConfigOpts(), WithRateLimitStore(customStore))...)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.rateLimit.Store != customStore {
			t.Fatal("expected custom store to be set")
		}
		if cfg.rateLimit.Default != (ratelimit.Rate{Requests: 60, Window: time.Minute}) {
			t.Fatalf("expected default rate to be preserved, got %+v", cfg.rateLimit.Default)
		}
		if _, ok := cfg.rateLimit.Routes["POST /auth/login"]; !ok {
			t.Fatal("expected default login route to be preserved")
		}
	})

	t.Run("route initializes enabled config by default", func(t *testing.T) {
		customRate := ratelimit.Rate{Requests: 5, Window: time.Minute}
		cfg, err := NewConfig(append(validConfigOpts(), WithRateLimitRoute("POST /custom/endpoint", customRate))...)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.rateLimit == nil {
			t.Fatal("expected rate limit config to be initialized")
		}
		if !cfg.rateLimit.Enabled {
			t.Fatal("expected rate limiting to be enabled by default")
		}
		if got := cfg.rateLimit.Routes["POST /custom/endpoint"]; got != customRate {
			t.Fatalf("expected custom route %+v, got %+v", customRate, got)
		}
	})
}

func validConfigOpts() []Option {
	return []Option{
		func(c *Config) {
			c.app.Name = "Test"
			c.app.BaseURL = "http://localhost"
			c.app.Database.Driver = DriverSQLite
			c.app.Database.URL = "file::memory:?cache=shared"
			c.session.TTL = 30 * 24 * time.Hour
			c.session.IdleTTL = 7 * 24 * time.Hour
			c.session.RefreshTokenTTL = 30 * 24 * time.Hour
			c.session.TokenTTL = 1 * time.Hour
			c.browser.Cookies.Name = "goauth_session"
			c.browser.AllowedOrigins = []string{"http://localhost"}
			c.registration.InviteSignup = false
			c.secret = Secret{Current: "0123456789abcdef0123456789abcdef"}
			// EnvironmentDev so applyDefaults auto-fills a log mailer when a
			// test doesn't provide its own WithMailer/WithEmail — the mailer
			// requirement is unconditional now (AdminLogin always needs it).
			c.app.Environment = EnvironmentDev
		},
	}
}

func TestNewConfig_Valid(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.app.Name != "Test" {
		t.Errorf("expected appName Test, got %s", cfg.app.Name)
	}
}

// NewConfig(opts...) is the only supported way to build a config — New()
// must refuse to run against anything else, so a bypassed or hand-built
// config can never reach production with unvalidated (and, for an empty
// secret, cryptographically unsafe) settings.

func TestNewConfig_SetsValidated(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.resolved.validated {
		t.Error("expected NewConfig to set validated = true on success")
	}
}

func TestNewConfig_InvalidReturnsNil(t *testing.T) {
	cfg, err := NewConfig() // no opts — fails validate()
	if err == nil {
		t.Fatal("expected error for empty config")
	}
	// Stronger than "validated is false": a failed NewConfig hands back no
	// Config at all, so there is nothing for a caller who ignored err to
	// pass to New().
	if cfg != nil {
		t.Error("expected NewConfig to return a nil *Config on failure")
	}
}

func TestNew_RejectsZeroValueConfig(t *testing.T) {
	_, err := New(t.Context(), &Config{})
	if err == nil {
		t.Fatal("expected New(&Config{}) to fail — a zero-value config was never validated")
	}
	if !strings.Contains(err.Error(), "NewConfig") {
		t.Errorf("expected error to point at NewConfig, got: %v", err)
	}
}

func TestNew_RejectsNilConfig(t *testing.T) {
	_, err := New(t.Context(), nil)
	if err == nil {
		t.Fatal("expected New(nil) to fail")
	}
	if !strings.Contains(err.Error(), "NewConfig") {
		t.Errorf("expected error to point at NewConfig, got: %v", err)
	}
}

func TestNew_RejectsDefaultConfigWithoutNewConfig(t *testing.T) {
	// A defaulted config — even with fields filled in by hand afterward —
	// must still be rejected, since it never went through validate().
	var cfg Config
	cfg.applyDefaults()
	cfg.app.Name = "Test"
	cfg.app.BaseURL = "http://localhost"
	cfg.app.Database.Driver = DriverSQLite
	cfg.app.Database.DB = &sql.DB{}
	cfg.secret = Secret{Current: "0123456789abcdef0123456789abcdef"}
	cfg.browser.AllowedOrigins = []string{"http://localhost"}

	_, err := New(t.Context(), &cfg)
	if err == nil {
		t.Fatal("expected New() to reject a config built without NewConfig")
	}
}

func TestNewConfig_Invalid(t *testing.T) {
	_, err := NewConfig(func(c *Config) { c.app.Name = "" })
	if err == nil {
		t.Fatal("expected error for invalid config")
	}
}

func TestNewConfig_OverridesDefault(t *testing.T) {
	cfg, err := NewConfig(
		func(c *Config) {
			c.app.Name = "Custom"
			c.app.BaseURL = "http://localhost"
			c.app.Environment = EnvironmentDev
			c.app.Database.Driver = DriverSQLite
			c.app.Database.URL = "file::memory:?cache=shared"
			c.session.TTL = 7 * 24 * time.Hour
			c.session.IdleTTL = 7 * 24 * time.Hour
			c.session.RefreshTokenTTL = 7 * 24 * time.Hour
			c.session.TokenTTL = 1 * time.Hour
			c.browser.Cookies.Name = "goauth_session"
			c.browser.AllowedOrigins = []string{"http://localhost"}
			c.registration.InviteSignup = false
			c.secret = Secret{Current: "0123456789abcdef0123456789abcdef"}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.session.TTL != 7*24*time.Hour {
		t.Errorf("expected sessionTTL 7d, got %v", cfg.session.TTL)
	}
}

func TestNewConfig_SameSiteDefault(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.browser.Cookies.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected SameSiteLaxMode, got %v", cfg.browser.Cookies.SameSite)
	}
}

func TestWithCookie_PartialConfigKeepsDefaults(t *testing.T) {
	cfg, err := NewConfig(append(validConfigOpts(), WithBrowser(BrowserConfig{AllowedOrigins: []string{"http://localhost"}, Cookies: CookieConfig{Name: "custom_session"}}))...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.browser.Cookies.Name != "custom_session" {
		t.Errorf("expected cookie name custom_session, got %q", cfg.browser.Cookies.Name)
	}
	if cfg.browser.Cookies.Path != "/" {
		t.Errorf("expected default cookie path /, got %q", cfg.browser.Cookies.Path)
	}
	if cfg.browser.Cookies.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected default SameSiteLaxMode, got %v", cfg.browser.Cookies.SameSite)
	}
}

func TestWithCookie_ExplicitOverridesDefaults(t *testing.T) {
	cfg, err := NewConfig(append(validConfigOpts(), WithBrowser(
		// Secure accompanies SameSite=None because browsers reject the pair
		// without it, and config.validate() now says so rather than letting
		// it fail silently in a browser.
		BrowserConfig{AllowedOrigins: []string{"http://localhost"}, Cookies: CookieConfig{Name: "custom", Domain: "localhost", Path: "/", SameSite: http.SameSiteNoneMode, Secure: SecureAlways()}}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.browser.Cookies.Name != "custom" {
		t.Errorf("expected cookie name custom, got %q", cfg.browser.Cookies.Name)
	}
	if cfg.browser.Cookies.Domain != "localhost" {
		t.Errorf("expected cookie domain example.com, got %q", cfg.browser.Cookies.Domain)
	}
	if cfg.browser.Cookies.Path != "/" {
		t.Errorf("expected cookie path /api, got %q", cfg.browser.Cookies.Path)
	}
	if cfg.browser.Cookies.SameSite != http.SameSiteNoneMode {
		t.Errorf("expected SameSiteNoneMode, got %v", cfg.browser.Cookies.SameSite)
	}
}

func TestValidate_SecretRequired(t *testing.T) {
	cfg := validTestConfig()
	cfg.secret = Secret{Current: ""}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for missing secret")
	}
	if !strings.Contains(err.Error(), "Secret: required") {
		t.Fatalf("expected secret required error, got %v", err)
	}
}

func TestValidate_SecretTooShort(t *testing.T) {
	cfg := validTestConfig()
	cfg.secret = Secret{Current: "0123456789abcdef0123456789abcde"}
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected error for 31-byte secret")
	}
	if !strings.Contains(err.Error(), "Secret: must be at least 32 bytes") {
		t.Fatalf("expected secret too short error, got %v", err)
	}
}

func TestValidate_Secret32BytesOK(t *testing.T) {
	cfg := validTestConfig()
	cfg.applyDefaults()
	err := cfg.validate()
	if err != nil {
		t.Fatalf("unexpected error for 32-byte secret: %v", err)
	}
}

func TestWithSecret_SetsSecret(t *testing.T) {
	var cfg Config
	WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"})(&cfg)
	if cfg.secret.Current != "0123456789abcdef0123456789abcdef" {
		t.Fatal("expected secret to be set")
	}
}

func TestPasswordHashingPepper_IsOptIn(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.passwordPepper.CurrentVersion != 0 || len(cfg.passwordPepper.Keys) != 0 {
		t.Fatal("password pepper should be disabled when PasswordHashingPepper is absent")
	}

	const pepper = "abcdef0123456789abcdef0123456789"
	cfg, err = NewConfig(append(validConfigOpts(), WithPasswordHashing(PasswordHashingConfig{Pepper: PasswordPepperConfig{
		CurrentVersion: 1,
		Keys:           map[uint32]string{1: pepper},
	}}))...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.passwordPepper.CurrentVersion != 1 || cfg.passwordPepper.Keys[1] != pepper {
		t.Fatal("PasswordHashingPepper did not preserve the configured secret")
	}
}

func TestPasswordHashingPepper_CopiesKeyMap(t *testing.T) {
	keys := map[uint32]string{1: "abcdef0123456789abcdef0123456789"}
	cfg, err := NewConfig(append(validConfigOpts(), WithPasswordHashing(PasswordHashingConfig{Pepper: PasswordPepperConfig{
		CurrentVersion: 1,
		Keys:           keys,
	}}))...)
	if err != nil {
		t.Fatal(err)
	}
	keys[1] = "mutated-after-option"
	if cfg.passwordPepper.Keys[1] != "abcdef0123456789abcdef0123456789" {
		t.Fatal("PasswordHashingPepper retained the caller's mutable map")
	}
	clone := cfg.clone()
	clone.passwordPepper.Keys[1] = "mutated-clone"
	if cfg.passwordPepper.Keys[1] != "abcdef0123456789abcdef0123456789" {
		t.Fatal("Config.clone shared the password pepper key map")
	}
}

func TestPasswordHashingPepper_RejectsMissingOrShortSecret(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  PasswordPepperConfig
	}{
		{name: "empty current key", cfg: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: ""}}},
		{name: "31 byte key", cfg: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: "0123456789abcdef0123456789abcde"}}},
		{name: "missing current key", cfg: PasswordPepperConfig{CurrentVersion: 2, Keys: map[uint32]string{1: "0123456789abcdef0123456789abcdef"}}},
		{name: "reserved zero version", cfg: PasswordPepperConfig{Keys: map[uint32]string{0: "0123456789abcdef0123456789abcdef"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConfig(append(validConfigOpts(), WithPasswordHashing(PasswordHashingConfig{Pepper: tc.cfg}))...)
			if err == nil || !strings.Contains(err.Error(), "PasswordHashing.Pepper") {
				t.Fatalf("error = %v, want password pepper configuration error", err)
			}
		})
	}
}

func TestNew_RejectsPasswordPepperMutatedAfterValidation(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}

	// Option is callable because it is an exported function type. Simulate a
	// missing environment value being applied after NewConfig validated cfg;
	// New must still fail closed at the final construction boundary.
	WithPasswordHashing(PasswordHashingConfig{Pepper: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: ""}}})(cfg)
	auth, err := New(t.Context(), cfg)
	if auth != nil {
		closeAuth(t, auth)
		t.Fatal("New returned an Auth for an empty configured password pepper")
	}
	if err == nil || !strings.Contains(err.Error(), "PasswordHashing.Pepper.Keys[1]: key version 1 must be at least 32 bytes") {
		t.Fatalf("New error = %v, want password pepper length error", err)
	}
}

func TestSecretRotatedAt_SetsTimestamp(t *testing.T) {
	var cfg Config
	rotatedAt := time.Date(2026, 9, 11, 18, 0, 0, 0, time.UTC)
	WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef", RotatedAt: rotatedAt})(&cfg)
	if !cfg.secret.RotatedAt.Equal(rotatedAt) {
		t.Fatalf("expected RotatedAt %v, got %v", rotatedAt, cfg.secret.RotatedAt)
	}
}

func TestSecretRotatedAt_DefaultIsZero(t *testing.T) {
	// Never configured: the fixed-epoch zero default keeps the stale-pepper
	// branch dormant rather than stamping boot time (which would disagree
	// across instances behind a load balancer).
	var cfg Config
	if !cfg.secret.RotatedAt.IsZero() {
		t.Fatalf("expected zero RotatedAt by default, got %v", cfg.secret.RotatedAt)
	}
}

func TestSecretRotation_SurvivesClone(t *testing.T) {
	// Rotation metadata must reach New() identically for every Auth built
	// from one Config — clone() must not drop it.
	cfg := validTestConfig()
	rotatedAt := time.Date(2026, 9, 11, 18, 0, 0, 0, time.UTC)
	WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef", Previous: "fedcba9876543210fedcba9876543210", RotatedAt: rotatedAt})(&cfg)
	cloned := cfg.clone()
	if !cloned.secret.RotatedAt.Equal(rotatedAt) || cloned.secret.Previous != "fedcba9876543210fedcba9876543210" {
		t.Fatalf("clone lost rotation settings: %+v", cloned.secret)
	}
}

type mockMailer struct{}

func (m *mockMailer) Send(_ context.Context, _, _, _, _ string) error { return nil }

// SameSite=None without Secure is rejected by every current browser, so the
// pairing yields no session at all rather than a weaker one. Catch it in
// config instead of leaving it to look like "login succeeds but never sticks".
func TestValidate_SameSiteNoneRequiresSecure(t *testing.T) {
	cfg := validTestConfig()
	cfg.browser.Cookies = CookieConfig{Name: "s", SameSite: http.SameSiteNoneMode}
	cfg.applyDefaults()
	err := cfg.validate()
	if err == nil {
		t.Fatal("expected an error for SameSite=None without Secure")
	}
	if !strings.Contains(err.Error(), "Browser.Cookies.SameSite: http.SameSiteNoneMode requires Secure cookies") {
		t.Errorf("unexpected error: %v", err)
	}
}

// The pairing the cross-site deployment actually needs.
func TestValidate_SameSiteNoneWithSecureIsAccepted(t *testing.T) {
	cfg := validTestConfig()
	cfg.browser.Cookies = CookieConfig{Name: "s", SameSite: http.SameSiteNoneMode, Secure: SecureAlways()}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatalf("SameSite=None with Secure must be accepted, got: %v", err)
	}
}

func TestValidate_ProviderBlankClientID(t *testing.T) {
	cfg := validTestConfig()
	cfg.providers = []port.OAuthProvider{google.New(google.Config{ClientSecret: "s"})}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected error for blank google ClientID")
	} else if !strings.Contains(err.Error(), "ClientID: required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_ProviderBlankClientSecret(t *testing.T) {
	cfg := validTestConfig()
	cfg.providers = []port.OAuthProvider{github.New(github.Config{ClientID: "id"})}
	if err := cfg.validate(); err == nil {
		t.Fatal("expected error for blank github ClientSecret")
	} else if !strings.Contains(err.Error(), "ClientSecret: required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_ProviderValidCredentialsAccepted(t *testing.T) {
	cfg := validTestConfig()
	cfg.providers = []port.OAuthProvider{
		google.New(google.Config{ClientID: "id", ClientSecret: "secret"}),
		github.New(github.Config{ClientID: "id", ClientSecret: "secret"}),
	}
	cfg.registration = RegistrationConfig{InviteTTL: time.Hour, VerificationCodeTTL: time.Minute}
	cfg.twoFactor = TwoFactorConfig{CodeTTL: time.Minute, DisableAdminTwoFactor: true}
	if err := cfg.validate(); err != nil {
		t.Fatalf("valid providers must be accepted, got: %v", err)
	}
}
