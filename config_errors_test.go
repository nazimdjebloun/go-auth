package goauth

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/provider/google"
	"github.com/nazimdjebloun/go-auth/ratelimit"
	"golang.org/x/oauth2"
)

func TestConfigIssuePublicPathsAndCodes(t *testing.T) {
	var nilProvider *mockProvider
	for _, tc := range []struct {
		name    string
		options []Option
		field   string
		code    ConfigIssueCode
	}{
		{"missing secret", []Option{WithSecret(Secret{Current: ""})}, "Secret", ConfigRequired},
		{"short secret", []Option{WithSecret(Secret{Current: "short"})}, "Secret", ConfigRange},
		{
			"missing database", []Option{WithApp(AppConfig{Name: "app", BaseURL: "https://example.com"})},
			"App.Database", ConfigRequired,
		},
		{
			"unsupported driver", []Option{Option{func(c *Config) { c.app.Database.Driver = "other" }}},
			"App.Database.Driver", ConfigUnsupported,
		},
		{
			"conflicting database sources", []Option{Option{func(c *Config) { c.app.Database.URL = "unused" }}},
			"App.Database", ConfigConflict,
		},
		{
			"invalid origin", []Option{WithBrowser(BrowserConfig{AllowedOrigins: []string{"https://example.com/path"}})},
			"Browser.AllowedOrigins[0]", ConfigInvalid,
		},
		{
			"plaintext API origin",
			[]Option{WithBrowser(BrowserConfig{APIURL: "http://example.com", AllowedOrigins: []string{"https://example.com"}})},
			"Browser.APIURL", ConfigInsecure,
		},
		{
			"duplicate cookie",
			[]Option{WithBrowser(BrowserConfig{
				AllowedOrigins: []string{"https://example.com"}, Cookies: CookieConfig{RefreshName: "goauth_session"},
			})},
			"Browser.Cookies.RefreshName", ConfigDuplicate,
		},
		{
			"CORS list index",
			[]Option{WithBrowser(BrowserConfig{
				AllowedOrigins: []string{"https://example.com"}, CORS: CORSConfig{AllowedHeaders: []string{"X-Good", "*"}},
			})},
			"Browser.CORS.AllowedHeaders[1]", ConfigInvalid,
		},
		{"negative session", []Option{WithSession(SessionConfig{TTL: -time.Second})}, "Session.TTL", ConfigRange},
		{
			"idle lifetime conflict", []Option{WithSession(SessionConfig{TTL: time.Hour, IdleTTL: 2 * time.Hour})},
			"Session.IdleTTL", ConfigConflict,
		},
		{
			"password concurrency", []Option{WithPasswordHashing(PasswordHashingConfig{Concurrency: -1})},
			"PasswordHashing.Concurrency", ConfigRange,
		},
		{
			"pepper version path", []Option{WithPasswordHashing(PasswordHashingConfig{
				Pepper: PasswordPepperConfig{Keys: map[uint32]string{2: "short"}},
			})},
			"PasswordHashing.Pepper.Keys[2]", ConfigRange,
		},
		{
			"empty authentication", []Option{WithAuthentication(AuthenticationConfig{})},
			"Authentication", ConfigRequired,
		},
		{
			"provider dependency", []Option{WithAuthentication(AuthenticationConfig{OAuth: true})},
			"Authentication.OAuth", ConfigDependency,
		},
		{
			"signup lifetime", []Option{WithRegistration(RegistrationConfig{InviteTTL: -time.Second})},
			"Registration.InviteTTL", ConfigRange,
		},
		{
			"two-factor lifetime", []Option{WithTwoFactor(TwoFactorConfig{CodeTTL: -time.Second})},
			"TwoFactor.CodeTTL", ConfigRange,
		},
		{
			"organization limit", []Option{WithOrganizations(OrganizationConfig{Enabled: true, MaxOrgsPerUser: 101})},
			"Organizations.MaxOrgsPerUser", ConfigRange,
		},
		{
			"app management dependency", []Option{WithAppPermissions(AppPermissionsConfig{EnabledManagementHTTP: true})},
			"AppPermissions.EnabledManagementHTTP", ConfigDependency,
		},
		{
			"org permission dependency", []Option{WithOrgPermissions(OrgPermissionsConfig{Enabled: true})},
			"OrgPermissions.Enabled", ConfigDependency,
		},
		{
			"maintenance interval", []Option{WithMaintenance(MaintenanceConfig{Interval: -time.Second})},
			"Maintenance.Interval", ConfigRange,
		},
		{
			"SMTP host", []Option{WithMailer(nil), WithEmail(EmailConfig{Port: 587, From: "auth@example.com"})},
			"Email.Host", ConfigRequired,
		},
		{
			"missing mailer", []Option{WithMailer(nil)}, "Email", ConfigDependency,
		},
		{"typed-nil provider", []Option{WithProvider(nilProvider)}, "Providers[0]", ConfigRequired},
		{
			"missing provider secret", []Option{WithProvider(google.New(google.Config{ClientID: "client"}))},
			"Providers[0].ClientSecret", ConfigRequired,
		},
		{
			"nil OAuth configuration", []Option{WithProvider(&nilOAuthConfigProvider{mockProvider{name: "test"}})},
			"Providers[0]", ConfigRequired,
		},
		{
			"default rate", []Option{WithRateLimit(RateLimitConfig{Default: ratelimit.Rate{Requests: -1, Window: time.Minute}})},
			"RateLimit.Default.Requests", ConfigRange,
		},
		{
			"route budget", []Option{WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"GET /reports": ratelimit.Rate{Requests: -1}}})},
			"RateLimit.Routes", ConfigRange,
		},
		{
			"trusted IP index", []Option{WithProxy(ProxyConfig{TrustedIPs: []string{"invalid"}})},
			"Proxy.TrustedIPs[0]", ConfigInvalid,
		},
		{
			"Redis adapter", []Option{WithRedis(RedisConfig{})}, "Redis", ConfigInvalid,
		},
		{
			"Redis startup timeout", []Option{WithRedis(RedisConfig{StartupTimeout: -time.Second})},
			"Redis.StartupTimeout", ConfigRange,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(minimalOpts(tc.options...)...)
			if cfg != nil {
				t.Fatal("invalid configuration produced a usable config")
			}
			var failure *ConfigError
			if !errors.As(err, &failure) {
				t.Fatalf("expected structured configuration failure, got %v", err)
			}
			found := false
			for _, issue := range failure.Issues {
				if issue.Field == "Config" || issue.Field == "" || issue.Message == "" {
					t.Fatalf("validator lost its field or explanation: %+v", issue)
				}
				requireGoNamedIssueMessage(t, issue)
				found = found || (issue.Field == tc.field && issue.Code == tc.code)
			}
			if !found {
				t.Fatalf("missing %s/%s in %+v", tc.field, tc.code, failure.Issues)
			}
		})
	}
}

type nilOAuthConfigProvider struct{ mockProvider }

func (*nilOAuthConfigProvider) OAuth2Config() *oauth2.Config { return nil }

func TestConfigErrorAggregatesAllSectionsAndNestedGroups(t *testing.T) {
	_, err := NewConfig(minimalOpts(
		WithSecret(Secret{Current: "short"}),
		WithSession(SessionConfig{TTL: -time.Second, IdleTTL: -time.Second}),
		WithBrowser(BrowserConfig{AllowedOrigins: []string{"bad", "http://example.com"}}),
		WithMaintenance(MaintenanceConfig{Interval: -time.Second}),
		WithPasswordHashing(PasswordHashingConfig{Pepper: PasswordPepperConfig{
			CurrentVersion: 3, Keys: map[uint32]string{0: "short", 1: "short", 2: "short"},
		}}),
		Option{func(c *Config) {
			c.app.Database.MaxOpenConns = -1
			c.app.Database.ConnMaxLifetime = -time.Second
			c.app.Database.ConnMaxIdleTime = -time.Second
		}},
	)...)
	var failure *ConfigError
	if !errors.As(err, &failure) {
		t.Fatalf("missing aggregate error: %v", err)
	}
	want := map[string]bool{
		"Secret": false, "Session.TTL": false, "Session.IdleTTL": false,
		"Browser.AllowedOrigins[0]": false, "Browser.AllowedOrigins[1]": false,
		"Maintenance.Interval": false, "PasswordHashing.Pepper.CurrentVersion": false,
		"PasswordHashing.Pepper.Keys[0]": false, "PasswordHashing.Pepper.Keys[1]": false,
		"PasswordHashing.Pepper.Keys[2]": false, "App.Database.MaxOpenConns": false,
		"App.Database.ConnMaxLifetime": false, "App.Database.ConnMaxIdleTime": false,
	}
	for _, issue := range failure.Issues {
		if _, expected := want[issue.Field]; expected {
			want[issue.Field] = true
		}
	}
	for field, found := range want {
		if !found || !strings.Contains(err.Error(), field) {
			t.Errorf("aggregate lost %s: %v", field, err)
		}
	}
}

func TestConfigErrorSurvivesStartupAndDescriptionWrapping(t *testing.T) {
	cfg, err := NewConfig(minimalOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	changeAfterValidation(cfg, WithSecret(Secret{Current: "short"}))
	_, describeErr := cfg.Describe()
	a, startupErr := New(t.Context(), cfg)
	if a != nil {
		closeAuth(t, a)
		t.Fatal("invalid config constructed an Auth")
	}
	var want []ConfigIssue
	for _, err := range []error{describeErr, startupErr, fmt.Errorf("application startup: %w", startupErr)} {
		var failure *ConfigError
		var issue *ConfigIssue
		if !errors.As(err, &failure) || !errors.As(err, &issue) {
			t.Fatalf("wrapping lost configuration type: %v", err)
		}
		if issue.Field != "Secret" || issue.Code != ConfigRange || !errors.Is(err, failure.Unwrap()[0]) {
			t.Fatalf("wrapping lost issue metadata/traversal: %+v", issue)
		}
		if want == nil {
			want = failure.Issues
		} else if !reflect.DeepEqual(want, failure.Issues) {
			t.Fatal("startup and description disagree on final configuration validation")
		}
	}
	for _, cfg := range []*Config{nil, {}} {
		_, err := cfg.Describe()
		var failure *ConfigError
		if !errors.As(err, &failure) || len(failure.Issues) != 1 || failure.Issues[0].Field != "Config" {
			t.Fatalf("invalid root config was not classified: %v", err)
		}
	}
}

func TestConfigErrorPresentationIsDeterministic(t *testing.T) {
	var baseline string
	for range 40 {
		rl := RateLimitConfig{Routes: map[string]ratelimit.Rate{
			"GET /a": {Requests: -1, Window: -time.Second},
			"GET /b": {Requests: -2, Window: -time.Minute},
		}}
		_, err := NewConfig(minimalOpts(WithRateLimit(rl), WithSecret(Secret{Current: "short"}))...)
		var failure *ConfigError
		if !errors.As(err, &failure) {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(failure)
		if err != nil {
			t.Fatal(err)
		}
		presentation := failure.Error() + string(encoded)
		if baseline == "" {
			baseline = presentation
		} else if presentation != baseline {
			t.Fatal("map iteration changed diagnostic ordering")
		}
	}
}

func TestConfigErrorsOmitSubmittedStringsAndCredentials(t *testing.T) {
	const marker = "DO-NOT-LOG-CREDENTIAL"
	_, err := NewConfig(minimalOpts(
		WithSecret(Secret{Current: marker}), WithMailer(nil),
		WithApp(AppConfig{
			Name: "app", Environment: Environment(marker), BaseURL: "https://example.com",
			Database: DatabaseConfig{Driver: Driver(marker), URL: "postgres://user:" + marker + "@example.com/db"},
		}),
		WithBrowser(BrowserConfig{
			AllowedOrigins: []string{"https://user:" + marker + "@example.com"},
			CORS:           CORSConfig{AllowedHeaders: []string{marker + "\r\n"}},
			Cookies:        CookieConfig{Name: marker + "\n"},
		}),
		WithPasswordHashing(PasswordHashingConfig{
			Pepper: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: marker}},
		}),
		WithEmail(EmailConfig{Host: marker, User: marker, Pass: marker, From: marker + " invalid"}),
		WithProvider(&mockProvider{name: marker}), WithProvider(&mockProvider{name: marker}),
		WithRateLimit(RateLimitConfig{Routes: map[string]ratelimit.Rate{"GET /" + marker + "/{": ratelimit.Rate{Requests: -1}}}),
		WithProxy(ProxyConfig{TrustedIPs: []string{marker}}),
	)...)
	var failure *ConfigError
	if !errors.As(err, &failure) {
		t.Fatalf("missing structured failure: %v", err)
	}
	encoded, marshalErr := json.Marshal(failure)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Error("configuration rejected", "issues", failure.Issues)
	for _, representation := range []string{
		err.Error(), string(encoded), logs.String(), fmt.Sprintf("%v %+v %#v", failure, failure, failure),
		fmt.Sprintf("%+v", failure.Unwrap()),
	} {
		if strings.Contains(representation, marker) {
			t.Fatal("configuration diagnostics echoed a submitted string or credential")
		}
	}
}

func TestConfigErrorsDoNotClassifyConnectivityOrSchemaFailures(t *testing.T) {
	for _, closed := range []bool{true, false} {
		db, err := sql.Open("sqlite", ":memory:?_pragma=foreign_keys(1)")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		if closed {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
		cfg, err := NewConfig(minimalOpts(
			WithApp(AppConfig{
				Name: "app", BaseURL: "https://example.com", Database: DatabaseConfig{Driver: DriverSQLite, DB: db},
			}),
			WithPasswordHashing(PasswordHashingConfig{BcryptCost: 4}),
		)...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Describe(); err != nil {
			t.Fatalf("inspection contacted an unavailable/unmigrated database: %v", err)
		}
		a, err := New(t.Context(), cfg)
		if a != nil {
			closeAuth(t, a)
			t.Fatal("construction accepted an unavailable/unmigrated database")
		}
		var failure *ConfigError
		if err == nil || errors.As(err, &failure) {
			t.Fatalf("infrastructure failure was classified as configuration: %v", err)
		}
		if closed && !errors.Is(err, sql.ErrConnDone) && !strings.Contains(err.Error(), "database is closed") {
			t.Fatalf("connectivity failure lost its cause: %v", err)
		}
	}
}

var (
	snakeCaseConfigKey   = regexp.MustCompile(`\b[a-z][a-z0-9]*_[a-z0-9_]+\b`)
	sectionMessagePrefix = regexp.MustCompile(`^[a-z][a-z_ ]*: `)
)

// Issue messages follow the Go field path, so they must name Go identifiers,
// never a snake_case key or a section prefix the path already states.
func requireGoNamedIssueMessage(t *testing.T, issue ConfigIssue) {
	t.Helper()
	if key := snakeCaseConfigKey.FindString(issue.Message); key != "" {
		t.Errorf("%s message names snake_case key %q: %s", issue.Field, key, issue.Message)
	}
	if prefix := sectionMessagePrefix.FindString(issue.Message); prefix != "" {
		t.Errorf("%s message repeats section prefix %q: %s", issue.Field, prefix, issue.Message)
	}
}

func TestNewConfigWithoutOptionsExplainsFirstRunFields(t *testing.T) {
	_, err := NewConfig()
	var failure *ConfigError
	if !errors.As(err, &failure) {
		t.Fatalf("expected structured configuration failure, got %v", err)
	}
	want := map[string]string{
		"App.Name":            `goauth.AppConfig{Name: "Acme"}`,
		"App.BaseURL":         `goauth.AppConfig{BaseURL: "http://localhost:3000"}`,
		"App.Database":        `goauth.DatabaseConfig{Driver: goauth.DriverSQLite`,
		"App.Database.Driver": "DriverPostgres, DriverSQLite or DriverMySQL",
	}
	want["Secret"] = `goauth.WithSecret(goauth.Secret{Current: os.Getenv("GOAUTH_SECRET")})`
	for _, issue := range failure.Issues {
		requireGoNamedIssueMessage(t, issue)
		if issue.Field == "Browser.APIURL" {
			t.Errorf("unset APIURL repeated the missing BaseURL: %s", issue.Message)
		}
		// AllowedOrigins defaults to BaseURL's origin, so a missing BaseURL
		// is reported once, on App.BaseURL.
		if issue.Field == "Browser.AllowedOrigins" {
			t.Errorf("unset AllowedOrigins repeated the missing BaseURL: %s", issue.Message)
		}
		if example, ok := want[issue.Field]; ok {
			if !strings.Contains(issue.Message, example) {
				t.Errorf("%s message lacks %q: %s", issue.Field, example, issue.Message)
			}
			delete(want, issue.Field)
		}
	}
	for field := range want {
		t.Errorf("missing first-run issue for %s in %v", field, err)
	}
}

func TestUnsetEnvironmentExplainsProductionRules(t *testing.T) {
	const hint = "App.Environment is unset and defaults to EnvironmentProd"
	localhost := func(env Environment) []Option {
		return []Option{
			WithApp(AppConfig{
				Name: "app", BaseURL: "http://localhost:3000", Environment: env,
				Database: DatabaseConfig{Driver: DriverSQLite, DB: &sql.DB{}},
			}),
			WithSecret(Secret{Current: "0123456789abcdef0123456789abcdef"}),
			WithBrowser(BrowserConfig{AllowedOrigins: []string{"http://localhost:3000"}}),
		}
	}
	issues := func(t *testing.T, env Environment) map[string]string {
		t.Helper()
		_, err := NewConfig(localhost(env)...)
		var failure *ConfigError
		if !errors.As(err, &failure) {
			t.Fatalf("expected structured configuration failure, got %v", err)
		}
		messages := map[string]string{}
		for _, issue := range failure.Issues {
			messages[issue.Field] = issue.Message
		}
		return messages
	}
	environmentDependent := []string{"Browser.APIURL", "Browser.AllowedOrigins[0]", "Email"}

	unset := issues(t, "")
	for _, field := range environmentDependent {
		if !strings.Contains(unset[field], hint) || !strings.Contains(unset[field], "goauth.EnvironmentDev") {
			t.Errorf("%s does not explain the unset environment: %q", field, unset[field])
		}
	}
	explicit := issues(t, EnvironmentProd)
	for _, field := range environmentDependent {
		if explicit[field] == "" || strings.Contains(explicit[field], hint) {
			t.Errorf("explicit production changed %s: %q", field, explicit[field])
		}
	}
	if _, err := NewConfig(localhost(EnvironmentDev)...); err != nil {
		t.Fatalf("the suggested development setting did not resolve the issues: %v", err)
	}

	cfg, err := NewConfig(minimalOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := cfg.Describe(); err != nil || d.Environment != EnvironmentProd {
		t.Fatalf("unset environment described as %q, %v; want %q", d.Environment, err, EnvironmentProd)
	}
}
