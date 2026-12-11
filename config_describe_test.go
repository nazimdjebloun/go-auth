package goauth

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/testdb"
	"github.com/nazimdjebloun/go-auth/provider/google"
	"github.com/nazimdjebloun/go-auth/ratelimit"
	"github.com/redis/go-redis/v9"
)

func TestConfigDescribeResolvesWithoutMutationOrWorkers(t *testing.T) {
	// Whole-section replacement clears earlier fields; later sections build on it.
	cfg, err := NewConfig(minimalOpts(
		WithBrowser(BrowserConfig{
			APIURL: "https://discarded.example.com", AllowedOrigins: []string{"https://discarded.example.com"},
		}),
		WithBrowser(BrowserConfig{AllowedOrigins: []string{"https://frontend.example.com"}}),
		WithSession(SessionConfig{TTL: 10 * time.Hour}),
		WithSession(SessionConfig{GraceWindow: Duration(0), TouchDebounce: Duration(0)}),
		WithRateLimit(RateLimitConfig{Store: fakeRateLimitStore{}}),
		WithProxy(ProxyConfig{TrustedIPs: []string{"192.0.2.1"}}),
		WithRateLimit(RateLimitConfig{ // replaces the supplied store
			DisabledRoutes: []string{"GET /reports"},
			Routes:         map[string]ratelimit.Rate{"GET /reports": {Requests: 7, Window: time.Minute}},
		}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	ttl := cfg.session.TTL
	before := memoryStoreWorkers(t)
	for range 3 {
		d, err := cfg.Describe()
		if err != nil {
			t.Fatal(err)
		}
		if d.Browser.APIURL != "https://example.com" || !d.Browser.Cookies.Secure ||
			d.Browser.Cookies.SameSite != "lax" || !d.Browser.Cookies.HTTPOnly {
			t.Fatalf("derived browser policy: %+v", d.Browser)
		}
		if d.Session.TTL != (30*24*time.Hour).String() || d.Session.GraceWindow != "0s" ||
			d.Session.TouchDebounce != "0s" || d.Session.MaxLifetime != "0s" {
			t.Fatalf("resolved session policy: %+v", d.Session)
		}
		if d.RateLimit.Store != "memory" || d.RateLimit.Routes["GET /reports"].Requests != 7 {
			t.Fatalf("resolved amended policy: %+v", d.RateLimit)
		}
		if !d.Background.Maintenance || !d.Background.RecoveryEmail || !d.Background.TwoFactorCleanup ||
			d.Background.AuditDelivery || d.Background.AuditRetention {
			t.Fatalf("default work: %+v", d.Background)
		}
		// Mutating a report must never configure the library.
		d.Browser.AllowedOrigins[0] = "https://forged.example.com"
		d.RateLimit.Routes["GET /reports"] = RateDescription{Requests: 999}
		d.Proxy.TrustedIPs[0] = "203.0.113.1"
		d.RateLimit.DisabledRoutes[0] = "GET /forged"
	}
	if cfg.session.TTL != ttl || cfg.browser.APIURL != "" || cfg.rateLimitConfig.Store != nil ||
		cfg.browser.AllowedOrigins[0] != "https://frontend.example.com" ||
		cfg.proxy.TrustedIPs[0] != "192.0.2.1" || cfg.rateLimitConfig.DisabledRoutes[0] != "GET /reports" {
		t.Fatal("description defaulting or mutation changed consumer configuration")
	}
	if memoryStoreWorkers(t) != before {
		t.Fatal("configuration inspection allocated memory-store cleanup workers")
	}
}

func TestConfigDescribeRejectsUnvalidatedAndChangedConfigs(t *testing.T) {
	for _, cfg := range []*Config{nil, {}} {
		if d, err := cfg.Describe(); err == nil || !reflect.DeepEqual(d, ConfigDescription{}) {
			t.Fatalf("unvalidated configuration returned a description: %+v, %v", d, err)
		}
	}
	cfg, err := NewConfig(minimalOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	changeAfterValidation(cfg, WithSecret(Secret{Current: "short"}), WithSession(SessionConfig{TTL: -time.Second}))
	d, err := cfg.Describe()
	if err == nil || !strings.Contains(err.Error(), "Secret:") || !strings.Contains(err.Error(), "Session.TTL:") ||
		!reflect.DeepEqual(d, ConfigDescription{}) {
		t.Fatalf("a config changed after validation was described as valid: %+v, %v", d, err)
	}
}

func TestConfigDescribeDatabaseOwnershipAndEffectiveLimits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		database DatabaseConfig
		source   string
		closeSQL bool
		open     int
		idle     int
	}{
		{
			name: "postgres defaults", database: DatabaseConfig{Driver: DriverPostgres, URL: "unused"},
			source: "url", closeSQL: true, open: 25, idle: 2,
		},
		{
			name: "mysql defaults", database: DatabaseConfig{Driver: DriverMySQL, URL: "unused"},
			source: "url", closeSQL: true, open: 25, idle: 2,
		},
		{
			name: "sqlite defaults", database: DatabaseConfig{Driver: DriverSQLite, URL: ":memory:"},
			source: "url", closeSQL: true, open: 1, idle: 1,
		},
		{
			name: "NoIdleConns",
			database: DatabaseConfig{
				Driver: DriverPostgres, URL: "unused", MaxOpenConns: 8, MaxIdleConns: NoIdleConns,
				ConnMaxLifetime: time.Hour, ConnMaxIdleTime: time.Minute,
			},
			source: "url", closeSQL: true, open: 8,
		},
		{
			name:     "borrowed db reports no limits",
			database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}}, source: "db",
		},
		{
			name:     "borrowed pgx pool owns only SQL adapter",
			database: DatabaseConfig{Driver: DriverPostgres, Pool: &pgxpool.Pool{}}, source: "pool", closeSQL: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com", Database: tc.database,
			}))...)
			if err != nil {
				t.Fatal(err)
			}
			d, err := cfg.Describe()
			if err != nil {
				t.Fatal(err)
			}
			if d.Database.Source != tc.source || d.Database.Driver != tc.database.Driver ||
				d.Database.CloseSQLHandle != tc.closeSQL || d.Database.CloseSuppliedPool {
				t.Fatalf("ownership: %+v", d.Database)
			}
			if tc.source != "url" {
				if d.Database.URLLimits != nil {
					t.Fatal("advertised library-applied limits for a borrowed handle")
				}
				return
			}
			limits := d.Database.URLLimits
			if limits == nil || limits.MaxOpenConns != tc.open || limits.MaxIdleConns != tc.idle ||
				limits.ConnMaxLifetime != tc.database.ConnMaxLifetime.String() ||
				limits.ConnMaxIdleTime != tc.database.ConnMaxIdleTime.String() {
				t.Fatalf("effective limits: %+v", limits)
			}
		})
	}
}

func TestDescribeMatchesConstructedCapabilitiesAndReusableConfig(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options []Option
	}{
		{name: "default"},
		{name: "database-only audit", options: []Option{WithAudit(AuditConfig{Enabled: true})}},
		{
			name: "optional capabilities and delivery",
			options: []Option{
				WithOrganizations(OrganizationConfig{Enabled: true}),
				WithAppPermissions(AppPermissionsConfig{Enabled: true, EnabledManagementHTTP: true}),
				WithOrgPermissions(OrgPermissionsConfig{Enabled: true, EnabledManagementHTTP: true}),
				WithProvider(&mockProvider{name: "mock"}), WithSecurity(SecurityConfig{AllowEmailChange: true}),
				WithAudit(AuditConfig{Enabled: true, RetentionDays: 31, Sinks: []audit.EventSink{startupBoundedSink{}}}),
			},
		},
		{
			name: "disabled optional work",
			options: []Option{
				WithRateLimit(RateLimitConfig{Disabled: true}), WithMaintenance(MaintenanceConfig{Disabled: true}),
				WithMailer(nil), WithTwoFactor(TwoFactorConfig{DisableAdminTwoFactor: true}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testdb.Open(t, "sqlite", "")
			if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
				t.Fatal(err)
			}
			options := minimalOpts(WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: DriverSQLite, DB: db},
			}), WithPasswordHashing(PasswordHashingConfig{BcryptCost: 4}))
			cfg, err := NewConfig(append(options, tc.options...)...)
			if err != nil {
				t.Fatal(err)
			}
			before, err := cfg.Describe()
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				a, err := New(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { closeAuth(t, a) })
				d := a.Describe()
				if !reflect.DeepEqual(d, before) {
					t.Fatalf("startup and config report differ: %+v / %+v", d, before)
				}
				s := a.Services()
				if d.Capabilities.EmailChange != !isDisabledCapability(s.Email) || d.Capabilities.OAuth != !isDisabledCapability(s.OAuth) ||
					d.Capabilities.Organizations != !isDisabledCapability(s.Org) ||
					d.Capabilities.AppPermissions != !isDisabledCapability(s.AppPermissions) ||
					d.Capabilities.OrgPermissions != !isDisabledCapability(s.OrgPermissions) ||
					d.Capabilities.Audit != (a.auditService != nil) {
					t.Fatalf("report does not match wired services: %+v", d.Capabilities)
				}
				if d.Background.RecoveryEmail != (a.recoveryWorker != nil) ||
					d.Background.Maintenance != (a.maintenance.cancel != nil) ||
					d.Background.TwoFactorCleanup != a.twoFactorStoreOwned {
					t.Fatalf("report does not match library work: %+v", d.Background)
				}
				wantDelivery := tc.name == "optional capabilities and delivery"
				if d.Background.AuditDelivery != wantDelivery || d.Background.AuditRetention != wantDelivery {
					t.Fatalf("audit work: %+v", d.Background)
				}
				wantProviders := []string{}
				if wantDelivery {
					wantProviders = []string{"mock"}
				}
				if !reflect.DeepEqual(d.Capabilities.OAuthProviders, wantProviders) {
					t.Fatalf("oauth providers = %#v, want %#v", d.Capabilities.OAuthProviders, wantProviders)
				}
				if encoded, err := json.Marshal(d.Capabilities); err != nil || !strings.Contains(string(encoded), `"oauthProviders":[`) {
					t.Fatalf("oauthProviders must encode as a list: %s, %v", encoded, err)
				}
				if len(d.Capabilities.OAuthProviders) > 0 {
					d.Capabilities.OAuthProviders[0] = "forged"
				}
				d.Browser.AllowedOrigins[0] = "https://forged.example.com"
				d.RateLimit.Routes["GET /forged"] = RateDescription{Requests: 999}
				if !reflect.DeepEqual(a.Describe(), before) {
					t.Fatal("returned description changed constructed configuration")
				}
				changeAfterValidation(cfg, WithSession(SessionConfig{TTL: time.Hour, IdleTTL: time.Hour}))
				if !reflect.DeepEqual(a.Describe(), before) {
					t.Fatal("changing the config changed a constructed instance")
				}
				changeAfterValidation(cfg, WithSession(SessionConfig{})) // restore defaults for the second construction
			}
		})
	}
}

func TestDescribeURLLimitsMatchOpenedDatabase(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "description.db") + "?_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := Migrate(t.Context(), db, MigrationOptions{Driver: "sqlite"}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewConfig(minimalOpts(
		WithApp(AppConfig{
			Name: "app", BaseURL: "https://example.com",
			Database: DatabaseConfig{Driver: DriverSQLite, URL: dsn, MaxOpenConns: 3},
		}),
		WithPasswordHashing(PasswordHashingConfig{BcryptCost: 4}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	d := a.Describe()
	if d.Database.Source != "url" || !d.Database.CloseSQLHandle || d.Database.URLLimits == nil ||
		d.Database.URLLimits.MaxOpenConns != a.db.Stats().MaxOpenConnections {
		t.Fatalf("report differs from opened connection: %+v", d.Database)
	}
	d.Database.URLLimits.MaxOpenConns = 999
	beforeClose := a.Describe()
	if beforeClose.Database.URLLimits.MaxOpenConns != 3 {
		t.Fatal("description retained a mutable limits pointer")
	}
	closeAuth(t, a)
	if !reflect.DeepEqual(a.Describe(), beforeClose) {
		t.Fatal("startup policy changed after Close")
	}
	if err := a.db.Ping(); err == nil {
		t.Fatal("owned SQL handle did not follow the reported shutdown policy")
	}
}

func TestConfigDescribeRateStoresAndRedisWithoutConnections(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "unused:1", ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = client.Close() })
	for _, tc := range []struct {
		name    string
		options []Option
		store   string
		notify  bool
	}{
		{name: "memory", store: "memory"},
		{name: "custom", store: "custom", options: []Option{WithRateLimit(RateLimitConfig{Store: fakeRateLimitStore{}})}},
		{name: "disabled", store: "disabled", options: []Option{WithRateLimit(RateLimitConfig{Disabled: true})}},
		{
			name: "redis", store: "redis", notify: true,
			options: []Option{WithRedis(RedisConfig{Client: client, Tokens: boolPtr(false)})},
		},
		{
			name: "redis with disabled rate", store: "disabled", notify: true,
			options: []Option{WithRedis(RedisConfig{Client: client}), WithRateLimit(RateLimitConfig{Disabled: true})},
		},
		{
			name: "custom with redis snapshots only", store: "custom",
			options: []Option{
				WithRateLimit(RateLimitConfig{Store: fakeRateLimitStore{}}),
				WithRedis(RedisConfig{
					Client: client, RateLimits: boolPtr(false), TwoFactorNotifications: boolPtr(false),
				}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(tc.options...)...)
			if err != nil {
				t.Fatal(err)
			}
			d, err := cfg.Describe()
			if err != nil {
				t.Fatal(err)
			}
			memory := tc.store == "memory"
			if d.RateLimit.Store != tc.store || d.RateLimit.CloseStoreOnShutdown != memory ||
				d.Background.RateLimitCleanup != memory || d.Redis.TwoFactorNotifications != tc.notify ||
				d.Background.TwoFactorCleanup == tc.notify || d.Redis.RateLimits != (tc.store == "redis") {
				t.Fatalf("store/worker selection: %+v / %+v / %+v", d.RateLimit, d.Redis, d.Background)
			}
			if tc.name == "redis" && (!d.Redis.Sessions || d.Redis.Tokens) {
				t.Fatalf("Redis capability selection: %+v", d.Redis)
			}
		})
	}
}

type sensitiveDescriptionMailer struct{ noopMailer }

func (sensitiveDescriptionMailer) String() string { panic("description formatted a live mailer") }

func TestDescribeOmitsCredentialsAndLiveObjectsInEveryRepresentation(t *testing.T) {
	root := strings.Repeat("ROOT-SECRET-", 4)
	pepper := strings.Repeat("PEPPER-SECRET-", 4)
	throwaway := uuid.NewString()
	dsn := fmt.Sprintf("postgres://dsn-user-%s:dsn-password-%s@unused:1/private-database", throwaway, throwaway)
	var representations []string
	// A custom mailer and SMTP cannot be combined, so each is described in a
	// configuration of its own.
	for _, delivery := range [][]Option{
		{WithMailer(sensitiveDescriptionMailer{})},
		{WithMailer(nil), WithEmail(EmailConfig{Host: "SMTP-HOST", Port: 587, From: "auth@example.com", User: "SMTP-USER", Pass: "SMTP-PASSWORD"})},
	} {
		var logs bytes.Buffer
		cfg, err := NewConfig(minimalOpts(append([]Option{
			WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com/private-link-path",
				Database: DatabaseConfig{Driver: DriverPostgres, URL: dsn},
			}),
			WithSecret(Secret{Current: root}),
			WithProvider(google.New(google.Config{
				ClientID: "OAUTH-CLIENT-ID", ClientSecret: "oauth-secret-" + throwaway, RedirectURL: "https://example.com/callback",
			})),
			WithPasswordHashing(PasswordHashingConfig{
				Pepper: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: pepper}},
			}),
			WithLogger(slog.New(slog.NewTextHandler(&logs, nil))),
		}, delivery...)...)...)
		if err != nil {
			t.Fatal(err)
		}
		d, err := cfg.Describe()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		// The provider name is public (it is in the sign-in URL); its credentials are not.
		if !strings.Contains(string(encoded), `"oauthProviders":["google"]`) {
			t.Fatalf("description omits the provider name: %s", encoded)
		}
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "auth", d)
		representations = append(representations, string(encoded), fmt.Sprintf("%v %+v %#v", d, d, d), logs.String())
	}
	for _, output := range representations {
		for _, forbidden := range []string{
			root, pepper, dsn, "dsn-password-" + throwaway, "dsn-user-" + throwaway, "SMTP-HOST", "SMTP-USER", "SMTP-PASSWORD",
			"OAUTH-CLIENT-ID", "oauth-secret-" + throwaway, "private-link-path", "sensitiveDescriptionMailer",
		} {
			if strings.Contains(output, forbidden) {
				t.Fatalf("description leaked %q", forbidden)
			}
		}
	}
	// Any interface/function/object field added in future must be consciously
	// reviewed, even if today's secret markers did not exercise that field.
	assertDescriptionDataOnly(t, reflect.TypeFor[ConfigDescription]())
}

func assertDescriptionDataOnly(t *testing.T, typ reflect.Type) {
	t.Helper()
	switch typ.Kind() {
	case reflect.Bool, reflect.Int, reflect.String:
	case reflect.Pointer, reflect.Slice:
		assertDescriptionDataOnly(t, typ.Elem())
	case reflect.Map:
		assertDescriptionDataOnly(t, typ.Key())
		assertDescriptionDataOnly(t, typ.Elem())
	case reflect.Struct:
		for field := range typ.NumField() {
			f := typ.Field(field)
			if !f.IsExported() || f.Tag.Get("json") == "" {
				t.Fatalf("unreviewed description field: %s.%s", typ, f.Name)
			}
			assertDescriptionDataOnly(t, f.Type)
		}
	default:
		t.Fatalf("description contains a live/opaque type: %s", typ)
	}
}

func TestDescribeDevelopmentCookiePolicy(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(
		WithApp(AppConfig{
			Name: "app", Environment: EnvironmentDev, BaseURL: "http://localhost:3000",
			Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}},
		}),
		WithBrowser(BrowserConfig{
			AllowedOrigins: []string{"http://localhost:3000"}, Cookies: CookieConfig{SameSite: http.SameSiteStrictMode},
		}),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	d, err := cfg.Describe()
	if err != nil {
		t.Fatal(err)
	}
	if d.Environment != EnvironmentDev || d.Browser.APIURL != "http://localhost:3000" ||
		d.Browser.Cookies.Secure || d.Browser.Cookies.SameSite != "strict" {
		t.Fatalf("development derivation: %+v", d.Browser)
	}
}

// A server-side client reads the CSRF cookie names from the description to
// send the forwarded token cookie as X-CSRF-Token, so renamed cookies must be
// reported as configured and defaults as resolved.
func TestDescribeReportsCookieNames(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cookies CookieConfig
		want    CookieDescription
	}{
		{"defaults", CookieConfig{}, CookieDescription{
			Name: "goauth_session", RefreshName: "goauth_refresh", ChallengeName: "_2fa_challenge", CSRFName: "_csrf",
			AdminName: "goauth_admin_session", AdminRefreshName: "goauth_admin_refresh",
			AdminChallengeName: "_goauth_admin_2fa_challenge", AdminCSRFName: "_goauth_admin_csrf",
		}},
		{"renamed", CookieConfig{
			Name: "shop_session", RefreshName: "shop_refresh", ChallengeName: "shop_challenge", CSRFName: "shop_csrf",
			AdminName: "shop_admin", AdminRefreshName: "shop_admin_refresh", AdminChallengeName: "shop_admin_challenge",
			AdminCSRFName: "shop_admin_csrf",
		}, CookieDescription{
			Name: "shop_session", RefreshName: "shop_refresh", ChallengeName: "shop_challenge", CSRFName: "shop_csrf",
			AdminName: "shop_admin", AdminRefreshName: "shop_admin_refresh", AdminChallengeName: "shop_admin_challenge",
			AdminCSRFName: "shop_admin_csrf",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(WithBrowser(BrowserConfig{
				AllowedOrigins: []string{"https://frontend.example.com"}, Cookies: tc.cookies,
			}))...)
			if err != nil {
				t.Fatal(err)
			}
			d, err := cfg.Describe()
			if err != nil {
				t.Fatal(err)
			}
			got := d.Browser.Cookies
			got.Domain, got.Path, got.SameSite, got.Secure, got.HTTPOnly = "", "", "", false, false
			if got != tc.want {
				t.Fatalf("cookie names:\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestDescribeReportsResolvedPasswordPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy domain.PasswordPolicy
		want   PasswordPolicyDescription
	}{
		{"default", domain.PasswordPolicy{}, PasswordPolicyDescription{MinLength: 8, MaxLength: 128, RequireLetter: true, RequireDigit: true}},
		{"explicit", domain.PasswordPolicy{MinLength: 12, RequireUppercase: true, RequireSpecial: true},
			PasswordPolicyDescription{MinLength: 12, MaxLength: 128, RequireUppercase: true, RequireSpecial: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(WithSecurity(SecurityConfig{PasswordPolicy: tc.policy}))...)
			if err != nil {
				t.Fatal(err)
			}
			d, err := cfg.Describe()
			if err != nil {
				t.Fatal(err)
			}
			if d.Authentication.PasswordPolicy != tc.want {
				t.Fatalf("password policy = %+v, want %+v", d.Authentication.PasswordPolicy, tc.want)
			}
			encoded, err := json.Marshal(d.Authentication)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(encoded), `"passwordPolicy":{"minLength":`) {
				t.Fatalf("passwordPolicy JSON shape: %s", encoded)
			}
		})
	}
}
