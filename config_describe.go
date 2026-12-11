package goauth

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/permission"
	"github.com/nazimdjebloun/go-auth/port"
)

// ConfigDescription is a detached, data-only view of effective startup policy.
// It allowlists operational settings; credentials, connection strings, key
// material, provider configuration and live objects are never copied into it.
// Durations are strings in Go duration syntax. It is not an importable Config,
// a connectivity check, a permission decision or a worker-health snapshot.
// Browser is nil for TransportServices; HTTP rate limiting and management
// capabilities then report disabled, independently of their inactive options.
type ConfigDescription struct {
	AppPermissions AppPermissionsDescription `json:"appPermissions"`
	OrgPermissions OrgPermissionsDescription `json:"orgPermissions"`
	Environment    Environment               `json:"environment"`
	Transport      Transport                 `json:"transport"`
	Browser        *BrowserDescription       `json:"browser,omitempty"`
	Session        SessionDescription        `json:"session"`
	Authentication AuthenticationDescription `json:"authentication"`
	Capabilities   CapabilityDescription     `json:"capabilities"`
	Database       DatabaseDescription       `json:"database"`
	RateLimit      RateLimitDescription      `json:"rateLimit"`
	Proxy          ProxyDescription          `json:"proxy"`
	Redis          RedisDescription          `json:"redis"`
	Background     BackgroundDescription     `json:"background"`
}

// PermissionDescription is a detached developer declaration, with scope given
// by its enclosing app/org section. Internal built-ins are not configuration.
type PermissionDescription struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	DefaultFor  []string `json:"defaultFor"`
}

// AppPermissionsDescription reports app policy and developer declarations.
type AppPermissionsDescription struct {
	Enabled         bool                    `json:"enabled"`
	ManagementHTTP  bool                    `json:"managementHttp"`
	DefaultRoleSlug string                  `json:"defaultRoleSlug"`
	Permissions     []PermissionDescription `json:"permissions"`
}

// OrgPermissionsDescription reports org policy and developer declarations.
type OrgPermissionsDescription struct {
	Enabled        bool                    `json:"enabled"`
	ManagementHTTP bool                    `json:"managementHttp"`
	Permissions    []PermissionDescription `json:"permissions"`
}

// BrowserDescription reports public origins and authentication-cookie policy.
// Challenge, CSRF and browser-binding cookies are always host-only at /.
type BrowserDescription struct {
	APIURL         string            `json:"apiUrl"`
	AllowedOrigins []string          `json:"allowedOrigins"` // effective: App.BaseURL's origin plus Browser.AllowedOrigins
	Cookies        CookieDescription `json:"cookies"`
}

// CookieDescription names cookies without including any cookie values.
// Domain and Path apply to session/refresh cookies in both app/admin contexts.
// CSRFName and AdminCSRFName name the double-submit token cookies: a
// server-side client that forwards a browser's cookies can send that cookie's
// value as X-CSRF-Token instead of requesting a token first.
type CookieDescription struct {
	Name               string `json:"name"`
	RefreshName        string `json:"refreshName"`
	ChallengeName      string `json:"challengeName"`
	CSRFName           string `json:"csrfName"`
	AdminName          string `json:"adminName"`
	AdminRefreshName   string `json:"adminRefreshName"`
	AdminChallengeName string `json:"adminChallengeName"`
	AdminCSRFName      string `json:"adminCsrfName"`
	Domain             string `json:"domain"`
	Path               string `json:"path"`
	SameSite           string `json:"sameSite"`
	Secure             bool   `json:"secure"`
	HTTPOnly           bool   `json:"httpOnly"`
}

// SessionDescription reports resolved lifetimes, including explicit zero
// grace/debounce values and a zero MaxLifetime meaning no lifetime cap.
type SessionDescription struct {
	TTL             string `json:"ttl"`
	IdleTTL         string `json:"idleTtl"`
	RefreshTokenTTL string `json:"refreshTokenTtl"`
	MaxLifetime     string `json:"maxLifetime"`
	TokenTTL        string `json:"tokenTtl"`
	GraceWindow     string `json:"graceWindow"`
	TouchDebounce   string `json:"touchDebounce"`
}

// AuthenticationDescription reports method selection and global account policy.
// Account-specific settings and action-specific assurance checks still apply.
// PasswordPolicy is the resolved policy new passwords must meet, so a frontend
// can check a password before sending it.
type AuthenticationDescription struct {
	EmailPassword             bool                      `json:"emailPassword"`
	OAuth                     bool                      `json:"oauth"`
	EmailPasswordRegistration bool                      `json:"emailPasswordRegistration"`
	OAuthRegistration         bool                      `json:"oauthRegistration"`
	PublicRegistration        bool                      `json:"publicRegistration"`
	InviteSignup              bool                      `json:"inviteSignup"`
	RequireEmailVerification  bool                      `json:"requireEmailVerification"`
	RequireEmail2FA           bool                      `json:"requireEmail2FA"`
	DefaultTwoFactor          bool                      `json:"defaultTwoFactor"`
	AdminTwoFactor            bool                      `json:"adminTwoFactor"`
	PasswordPolicy            PasswordPolicyDescription `json:"passwordPolicy"`
}

// PasswordPolicyDescription reports the resolved password policy. Lengths
// count Unicode code points, and the defaults are already applied.
type PasswordPolicyDescription struct {
	MinLength        int  `json:"minLength"`
	MaxLength        int  `json:"maxLength"`
	RequireLetter    bool `json:"requireLetter"`
	RequireUppercase bool `json:"requireUppercase"`
	RequireDigit     bool `json:"requireDigit"`
	RequireSpecial   bool `json:"requireSpecial"`
}

// CapabilityDescription reports optional service availability and audit recording.
// OAuth availability means providers are registered; the authentication and
// registration policy determines which provider flows may be used.
// OAuthProviders lists the registered provider names in registration order:
// the names a frontend uses to start sign-in. It is empty, not nil, when no
// provider is registered, so it encodes as [] rather than null.
type CapabilityDescription struct {
	EmailChange                 bool     `json:"emailChange"`
	OAuth                       bool     `json:"oauth"`
	OAuthProviders              []string `json:"oauthProviders"`
	Organizations               bool     `json:"organizations"`
	AppPermissions              bool     `json:"appPermissions"`
	AppPermissionManagementHTTP bool     `json:"appPermissionManagementHttp"`
	OrgPermissions              bool     `json:"orgPermissions"`
	OrgPermissionManagementHTTP bool     `json:"orgPermissionManagementHttp"`
	Audit                       bool     `json:"audit"`
}

// DatabaseDescription omits the connection string, addresses and live handles.
// Source is "url", "db" or "pool". A borrowed pgx pool has a library-owned
// SQL adapter, so CloseSQLHandle is true while CloseSuppliedPool stays false.
type DatabaseDescription struct {
	Driver            Driver                     `json:"driver"`
	Source            string                     `json:"source"`
	CloseSQLHandle    bool                       `json:"closeSqlHandle"`
	CloseSuppliedPool bool                       `json:"closeSuppliedPool"`
	URLLimits         *DatabaseLimitsDescription `json:"urlLimits,omitempty"`
}

// DatabaseLimitsDescription reports limits go-auth applies to a URL-created
// database. Borrowed DB/Pool limits are caller-managed and are not inspected.
type DatabaseLimitsDescription struct {
	MaxOpenConns    int    `json:"maxOpenConns"`
	MaxIdleConns    int    `json:"maxIdleConns"`
	ConnMaxLifetime string `json:"connMaxLifetime"`
	ConnMaxIdleTime string `json:"connMaxIdleTime"`
}

// RateDescription reports one request budget and its duration window.
type RateDescription struct {
	Requests int    `json:"requests"`
	Window   string `json:"window"`
}

// RateLimitDescription reports middleware policy, not route registration.
// Store is "disabled", "memory", "redis" or "custom". Custom stores and
// Redis clients remain caller-owned. Routes contains configured overrides;
// DisabledRoutes exemptions and enabled HTTP routes determine their use.
type RateLimitDescription struct {
	Enabled              bool                       `json:"enabled"`
	Store                string                     `json:"store"`
	CloseStoreOnShutdown bool                       `json:"closeStoreOnShutdown"`
	Default              RateDescription            `json:"default"`
	Routes               map[string]RateDescription `json:"routes"`
	DisabledRoutes       []string                   `json:"disabledRoutes"`
	IPv6Subnet           int                        `json:"ipv6Subnet"`
}

// ProxyDescription reports the trusted proxies that decide the client IP. It
// is empty in TransportServices, where go-auth serves no HTTP.
type ProxyDescription struct {
	TrustedIPs      []string `json:"trustedIps"`
	IPAddressHeader string   `json:"ipAddressHeader"`
}

// RedisDescription reports selected capabilities without client configuration,
// prefixes, addresses or keys. SQL remains authoritative for cached records.
type RedisDescription struct {
	Sessions               bool `json:"sessions"`
	Tokens                 bool `json:"tokens"`
	RateLimits             bool `json:"rateLimits"`
	TwoFactorNotifications bool `json:"twoFactorNotifications"`
}

// BackgroundDescription identifies library work enabled at startup. Config
// inspection predicts this work; it starts none. Auth inspection describes the
// constructed instance, not current worker health or whether Close was called.
// Cleanup inside caller-supplied integrations is outside this description.
type BackgroundDescription struct {
	Maintenance         bool   `json:"maintenance"`
	MaintenanceInterval string `json:"maintenanceInterval"`
	RecoveryEmail       bool   `json:"recoveryEmail"`
	AuditDelivery       bool   `json:"auditDelivery"`
	AuditRetention      bool   `json:"auditRetention"`
	RateLimitCleanup    bool   `json:"rateLimitCleanup"`
	TwoFactorCleanup    bool   `json:"twoFactorCleanup"`
}

// Describe resolves and validates a private copy using the same rules as New.
// It opens no connections and starts no workers. Validation can consult custom
// integration metadata, just as NewConfig does. Errors return a zero description.
// Apply options sequentially; concurrent mutation of Config is unsupported.
func (c *Config) Describe() (ConfigDescription, error) {
	cfg, err := resolveConfig(c)
	if err != nil {
		return ConfigDescription{}, err
	}
	return describeConfig(&cfg), nil
}

// Describe returns the effective startup policy captured by this Auth instance.
// Returned collections are detached. It performs no SQL/Redis calls and does
// not invoke integration methods. Startup policy remains inspectable after Close.
func (a *Auth) Describe() ConfigDescription {
	return describeConfig(&a.cfg)
}

func describeConfig(c *Config) ConfigDescription {
	redis := RedisDescription{}
	if r := c.redis; r != nil {
		redis = RedisDescription{
			Sessions: redisEnabled(r.Sessions), Tokens: redisEnabled(r.Tokens),
			RateLimits:             c.httpRateLimitEnabled() && redisEnabled(r.RateLimits),
			TwoFactorNotifications: redisEnabled(r.TwoFactorNotifications),
		}
	}
	var browser *BrowserDescription
	if c.browserEnabled() {
		browser = describeBrowser(c)
	}
	rate := describeRateLimit(c, redis)
	policy := c.security.PasswordPolicy.WithDefaults()
	appDeclarations := make([]PermissionDescription, 0, len(c.appPermissions.Permissions))
	for _, p := range c.appPermissions.Permissions {
		appDeclarations = append(appDeclarations, PermissionDescription{Key: p.Key, Name: p.Name, Description: p.Description, DefaultFor: roleNames(p.DefaultRoles)})
	}
	orgDeclarations := make([]PermissionDescription, 0, len(c.orgPermissions.Permissions))
	for _, p := range c.orgPermissions.Permissions {
		orgDeclarations = append(orgDeclarations, PermissionDescription{Key: p.Key, Name: p.Name, Description: p.Description, DefaultFor: roleNames(p.DefaultRoles)})
	}
	return ConfigDescription{
		AppPermissions: AppPermissionsDescription{Enabled: c.appPermissions.Enabled, ManagementHTTP: c.browserEnabled() && c.appPermissions.EnabledManagementHTTP, DefaultRoleSlug: c.appPermissions.DefaultRoleSlug, Permissions: appDeclarations},
		OrgPermissions: OrgPermissionsDescription{Enabled: c.orgPermissions.Enabled, ManagementHTTP: c.browserEnabled() && c.orgPermissions.EnabledManagementHTTP, Permissions: orgDeclarations},
		Environment:    c.app.Environment.normalize(), Transport: c.transport, Browser: browser,
		Session: SessionDescription{
			TTL: c.session.TTL.String(), IdleTTL: c.session.IdleTTL.String(),
			RefreshTokenTTL: c.session.RefreshTokenTTL.String(), MaxLifetime: c.session.MaxLifetime.String(),
			TokenTTL: c.session.TokenTTL.String(), GraceWindow: c.resolved.graceWindow.String(),
			TouchDebounce: c.resolved.touchDebounce.String(),
		},
		Authentication: AuthenticationDescription{
			EmailPassword: c.authentication.EmailPassword, OAuth: c.authentication.OAuth,
			EmailPasswordRegistration: c.registration.EmailPassword, OAuthRegistration: c.registration.OAuth,
			PublicRegistration: c.registration.AllowPublic, InviteSignup: c.registration.InviteSignup,
			RequireEmailVerification: c.registration.RequireEmailVerification,
			RequireEmail2FA:          c.twoFactor.RequireEmail2FA, DefaultTwoFactor: c.twoFactor.DefaultEnabled,
			AdminTwoFactor: !c.twoFactor.DisableAdminTwoFactor,
			PasswordPolicy: PasswordPolicyDescription{
				MinLength: policy.MinLength, MaxLength: policy.MaxLength,
				RequireLetter: policy.RequireLetter, RequireUppercase: policy.RequireUppercase,
				RequireDigit: policy.RequireDigit, RequireSpecial: policy.RequireSpecial,
			},
		},
		Capabilities: CapabilityDescription{
			EmailChange: c.security.AllowEmailChange, OAuth: len(c.providers) > 0, OAuthProviders: providerNames(c.providers),
			Organizations: c.organizations.Enabled, AppPermissions: c.appPermissions.Enabled,
			OrgPermissions: c.orgPermissions.Enabled, Audit: c.audit.Enabled,
			AppPermissionManagementHTTP: c.browserEnabled() && c.appPermissions.EnabledManagementHTTP,
			OrgPermissionManagementHTTP: c.browserEnabled() && c.orgPermissions.EnabledManagementHTTP,
		},
		Database: describeDatabase(c.app.Database), RateLimit: rate, Proxy: describeProxy(c), Redis: redis,
		Background: BackgroundDescription{
			Maintenance: !c.maintenance.Disabled, MaintenanceInterval: c.maintenance.withDefaults().Interval.String(),
			RecoveryEmail:    c.mailer != nil || c.email != nil,
			AuditDelivery:    c.audit.Enabled && len(c.audit.Sinks) > 0,
			AuditRetention:   c.audit.Enabled && c.audit.RetentionDays > 0,
			RateLimitCleanup: rate.CloseStoreOnShutdown, TwoFactorCleanup: !redis.TwoFactorNotifications,
		},
	}
}

func providerNames(providers []port.OAuthProvider) []string {
	names := make([]string, 0, len(providers))
	for _, p := range providers {
		names = append(names, p.Name())
	}
	return names
}

func describeBrowser(c *Config) *BrowserDescription {
	b := c.browser.Cookies
	sameSite := "default"
	switch b.SameSite {
	case http.SameSiteLaxMode:
		sameSite = "lax"
	case http.SameSiteStrictMode:
		sameSite = "strict"
	case http.SameSiteNoneMode:
		sameSite = "none"
	}
	return &BrowserDescription{
		APIURL: c.resolved.apiURL, AllowedOrigins: append([]string(nil), c.resolved.origins...),
		Cookies: CookieDescription{
			Name: b.Name, RefreshName: b.RefreshName, ChallengeName: b.ChallengeName, CSRFName: b.CSRFName,
			AdminName: b.AdminName, AdminRefreshName: b.AdminRefreshName, AdminChallengeName: b.AdminChallengeName,
			AdminCSRFName: b.AdminCSRFName, Domain: b.Domain, Path: "/", SameSite: sameSite, Secure: c.resolved.cookieSecure, HTTPOnly: true,
		},
	}
}

func describeDatabase(c DatabaseConfig) DatabaseDescription {
	d := DatabaseDescription{Driver: c.Driver}
	switch {
	case c.Pool != nil:
		d.Source, d.CloseSQLHandle = "pool", true
	case c.DB != nil:
		d.Source = "db"
	default:
		d.Source, d.CloseSQLHandle = "url", true
		open, idle, _ := c.connectionLimits() // configuration was validated
		d.URLLimits = &DatabaseLimitsDescription{
			MaxOpenConns: open, MaxIdleConns: idle,
			ConnMaxLifetime: c.ConnMaxLifetime.String(), ConnMaxIdleTime: c.ConnMaxIdleTime.String(),
		}
	}
	return d
}

func describeProxy(c *Config) ProxyDescription {
	if !c.browserEnabled() {
		return ProxyDescription{TrustedIPs: []string{}}
	}
	return ProxyDescription{TrustedIPs: append([]string{}, c.proxy.TrustedIPs...), IPAddressHeader: c.proxy.IPAddressHeader}
}

func describeRateLimit(c *Config, redis RedisDescription) RateLimitDescription {
	if !c.browserEnabled() {
		// Inactive HTTP intent is neither effective policy nor diagnostic data.
		return RateLimitDescription{Store: "disabled", Default: RateDescription{Window: "0s"}}
	}
	r := c.rateLimit
	d := RateLimitDescription{
		Enabled: c.httpRateLimitEnabled(), Store: "disabled",
		Default:        RateDescription{Requests: r.Default.Requests, Window: r.Default.Window.String()},
		Routes:         make(map[string]RateDescription, len(r.Routes)),
		DisabledRoutes: append([]string(nil), r.DisabledRoutes...), IPv6Subnet: r.IPv6Subnet,
	}
	for pattern, rate := range r.Routes {
		d.Routes[pattern] = RateDescription{Requests: rate.Requests, Window: rate.Window.String()}
	}
	if d.Enabled {
		switch {
		case redis.RateLimits:
			d.Store = "redis"
		case c.set.rateLimitStore:
			d.Store = "custom"
		default:
			d.Store, d.CloseStoreOnShutdown = "memory", true
		}
	}
	return d
}

func roleNames[R permission.AppDefaultRole | permission.OrgDefaultRole](roles []R) []string {
	if roles == nil {
		return nil
	}
	out := make([]string, len(roles))
	for i, role := range roles {
		out[i] = string(role)
	}
	return out
}
