package goauth

import (
	"log/slog"
	"time"

	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/hasher"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/port"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// Config is the top-level configuration for go-auth. Build it with
// NewConfig(opts...), which is the only way to produce one New() accepts.
//
// Every field is unexported, and that — not the name of the type — is what
// makes NewConfig the single supported entry point: &goauth.Config{}
// compiles but has no field a caller outside this package can set, and New()
// rejects it. The type is exported so it can be named — held in a variable,
// stored on a struct, returned from a helper that assembles options from the
// environment — none of which was possible while the type was unexported.
type Config struct {
	// Consumer intent — exactly what the With* options were handed, unmodified.
	// Never read a field here that has a twin in resolved; read the twin.
	app            AppConfig
	transport      Transport
	startupTimeout time.Duration // New's deadline when its context has none; not user-settable
	session        SessionConfig
	security       SecurityConfig
	twoFactor      TwoFactorConfig
	browser        BrowserConfig
	csrf           *httpmw.CSRFTokenConfig
	registration   RegistrationConfig
	authentication AuthenticationConfig
	organizations  OrganizationConfig
	appPermissions AppPermissionsConfig
	orgPermissions OrgPermissionsConfig
	redis          *RedisConfig
	audit          AuditConfig
	maintenance    MaintenanceConfig
	email          *EmailConfig
	secret         string               // app-wide root key; cryptographic consumers receive purpose-derived subkeys
	passwordPepper PasswordPepperConfig // independent, versioned key material; zero value disables password peppering

	// Live objects the consumer supplied, not data to snapshot.
	mailer              port.Mailer
	templates           port.TemplateProvider
	providers           []port.OAuthProvider
	auditSinks          []audit.EventSink
	logger              *slog.Logger
	rateLimit           *ratelimit.Config
	passwordHasher      port.Hasher // PasswordHashingConfig.Hasher; nil = bcrypt
	bcryptCost          int         // PasswordHashingConfig.BcryptCost; 0 = default 12
	passwordConcurrency int
	passwordWorkLimiter *hasher.WorkLimiter

	resolved resolved
	set      sectionsSet
}

// resolved holds every value applyDefaults computed, kept apart from the
// intent fields above so the distinction is structural rather than a comment
// asking a reader not to touch the neighbouring field.
//
// The rule for what lands here: a setting whose zero value is a legitimate
// choice needs both an intent field (a pointer, so nil means "unset") and a
// resolved twin — 0 is a real GraceWindow ("off") and false is a real
// cookie Secure. A setting whose zero value can only mean "unset" is simply
// defaulted in place and never appears here, which is why TTLs do not.
type resolved struct {
	apiURL        string        // resolved public API origin; preserves omitted intent across revalidation
	origins       []string      // App.BaseURL's origin plus Browser.AllowedOrigins; see allowedOrigins
	graceWindow   time.Duration // from session.GraceWindow (nil = 5s)
	touchDebounce time.Duration // from session.TouchDebounce (nil = 5m)
	allowHTTPURLs bool          // from security.AllowHTTPURLs (nil = dev only)
	cookieSecure  bool          // from browser.Cookies.Secure (nil = derived from APIURL and Environment)

	// validated is set only by NewConfig() after validate() succeeds. New()
	// checks it, which is what stops a hand-built &Config{} — the fields are
	// unexported, so such a value can never be populated, only passed.
	validated bool
}

// sectionsSet records which sections the consumer actually called an option
// for. Bool fields have no "unset" state, so a section-level default can only
// be applied to a section nobody touched — see applyDefaults.
type sectionsSet struct {
	authentication bool
	registration   bool
	rateLimitStore bool // true once WithRateLimitStore/WithRateLimit set a Store — that Store is the consumer's, Close() must not touch it
}

// Option configures a config. It is an alias rather than a defined type so
// that the With* functions keep returning the same underlying signature, and
// consumers can name it — `[]goauth.Option{...}` — to build option sets
// conditionally. Naming the option type does not weaken the guarantee above:
// Config's fields stay unexported, so NewConfig remains the only way to
// produce a value New() accepts.
type Option = func(*Config)

// NewConfig applies the given option functions to a default config and
// validates the result. If validation fails, the returned error includes
// all invalid fields. This is the only way to produce a config that New()
// will accept — see the config type's doc comment.
// New reapplies defaults and validation to its own copy, so options applied
// after NewConfig cannot bypass startup security checks.
// NewConfig does not start background work or allocate a default rate-limit store.
func NewConfig(opts ...Option) (*Config, error) {
	var cfg Config
	for _, opt := range opts {
		opt(&cfg)
	}
	cfg.applyDefaults()
	if err := (&cfg).validate(); err != nil {
		return nil, err
	}
	cfg.resolved.validated = true
	return &cfg, nil
}

// clone returns a deep copy of c that shares only live objects the consumer
// owns (DB handles, mailer, templates, providers, logger, rate-limit store,
// password-work limiter).
// Every value New() resolves defaults onto is copied, so reusing one *Config
// for two New() calls cannot leak the first call's resolutions into the
// second — notably browser slices/pointers and middleware dependencies,
// rateLimit.Logger, and the driver/database opened flags.
func (c *Config) clone() Config {
	cfg := *c
	cfg.appPermissions = cloneAppPermissions(c.appPermissions)
	cfg.orgPermissions = cloneOrgPermissions(c.orgPermissions)
	cfg.redis = cloneRedis(c.redis)
	if c.app.Database.MaxIdleConns != nil {
		idle := *c.app.Database.MaxIdleConns
		cfg.app.Database.MaxIdleConns = &idle
	}

	cfg.browser.AllowedOrigins = append([]string(nil), c.browser.AllowedOrigins...)
	cfg.browser.CORS.AllowedHeaders = append([]string(nil), c.browser.CORS.AllowedHeaders...)
	cfg.browser.CORS.ExposedHeaders = append([]string(nil), c.browser.CORS.ExposedHeaders...)
	cfg.browser.CORS.AllowedMethods = append([]string(nil), c.browser.CORS.AllowedMethods...)
	if c.csrf != nil {
		tok := *c.csrf
		cfg.csrf = &tok
	}
	if c.security.AllowHTTPURLs != nil {
		v := *c.security.AllowHTTPURLs
		cfg.security.AllowHTTPURLs = &v
	}
	if c.session.GraceWindow != nil {
		v := *c.session.GraceWindow
		cfg.session.GraceWindow = &v
	}
	if c.session.TouchDebounce != nil {
		v := *c.session.TouchDebounce
		cfg.session.TouchDebounce = &v
	}
	if c.browser.Cookies.Secure != nil {
		v := *c.browser.Cookies.Secure
		cfg.browser.Cookies.Secure = &v
	}
	if c.email != nil {
		e := *c.email
		cfg.email = &e
	}
	if c.rateLimit != nil {
		rl := *c.rateLimit
		if c.rateLimit.Routes != nil {
			rl.Routes = make(map[string]ratelimit.Rate, len(c.rateLimit.Routes))
			for k, v := range c.rateLimit.Routes {
				rl.Routes[k] = v
			}
		}
		rl.TrustedIPs = append([]string(nil), c.rateLimit.TrustedIPs...)
		rl.DisabledRoutes = append([]string(nil), c.rateLimit.DisabledRoutes...)
		// Only consumer-supplied stores may be shared across Auth instances.
		if !c.set.rateLimitStore {
			rl.Store = nil
		}
		cfg.rateLimit = &rl
	}
	cfg.providers = append([]port.OAuthProvider(nil), c.providers...)
	cfg.auditSinks = append([]audit.EventSink(nil), c.auditSinks...)
	if c.audit.Sinks != nil {
		cfg.audit.Sinks = append([]audit.EventSink(nil), c.audit.Sinks...)
	}
	if c.passwordPepper.Keys != nil {
		cfg.passwordPepper.Keys = make(map[uint32]string, len(c.passwordPepper.Keys))
		for version, secret := range c.passwordPepper.Keys {
			cfg.passwordPepper.Keys[version] = secret
		}
	}

	return cfg
}
