package goauth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// BrowserConfig describes the public HTTP deployment. CSRF and challenge
// binding are mandatory; this section only configures browser transport.
type BrowserConfig struct {
	APIURL string // public API origin; defaults to the origin of AppConfig.BaseURL
	// AllowedOrigins lists frontend origins besides AppConfig.BaseURL's, which
	// is always allowed when it is https:// (or http:// in EnvironmentDev).
	// Exact origins only; no wildcards.
	AllowedOrigins []string
	CORS           CORSConfig // additional application headers and methods
	Cookies        CookieConfig
}

// CORSConfig extends the default CORS headers and methods. Empty slices keep
// the defaults. Origins and cookie policy remain in BrowserConfig.
type CORSConfig = httpmw.CORSConfig

// CookieConfig controls authentication-cookie delivery. Every cookie uses
// Path /. Challenge, CSRF and browser-binding cookies are host-only and
// inherit Secure and SameSite. Every cookie is HttpOnly.
type CookieConfig struct {
	Name               string        // default goauth_session
	RefreshName        string        // default goauth_refresh
	ChallengeName      string        // default _2fa_challenge
	CSRFName           string        // default _csrf
	AdminName          string        // default goauth_admin_session
	AdminRefreshName   string        // default goauth_admin_refresh
	AdminChallengeName string        // default _goauth_admin_2fa_challenge
	AdminCSRFName      string        // default _goauth_admin_csrf
	Domain             string        // session/refresh scope; empty means host-only
	SameSite           http.SameSite // default Lax
	Secure             *bool         // nil derives from APIURL and Environment; false is development-only
}

// WithBrowser configures browser origins and cookie delivery. Repeated calls
// replace this section. Slices and pointer values are copied on application.
// It does not select a transport; these settings are inactive in TransportServices.
// Stored settings are resolved and revalidated by NewConfig, New or Describe
// when TransportBrowser is selected.
func WithBrowser(cfg BrowserConfig) Option {
	return func(c *Config) {
		c.browser = cfg
		c.browser.AllowedOrigins = append([]string(nil), cfg.AllowedOrigins...)
		c.browser.CORS.AllowedHeaders = append([]string(nil), cfg.CORS.AllowedHeaders...)
		c.browser.CORS.ExposedHeaders = append([]string(nil), cfg.CORS.ExposedHeaders...)
		c.browser.CORS.AllowedMethods = append([]string(nil), cfg.CORS.AllowedMethods...)
		if cfg.Cookies.Secure != nil {
			v := *cfg.Cookies.Secure
			c.browser.Cookies.Secure = &v
		}
	}
}

// SecureAlways requires secure cookies, including in development.
func SecureAlways() *bool { return boolPtr(true) }

// SecureNever permits ordinary HTTP cookies in EnvironmentDev only.
func SecureNever() *bool { return boolPtr(false) }

// allowedOrigins is the effective browser origin list: App.BaseURL's origin
// followed by Browser.AllowedOrigins, without repeats. BaseURL is the frontend
// that email links open, so it always calls the API; listing it again is not
// required. Its origin is added only when a listed origin could be the same:
// HTTPS, or HTTP in EnvironmentDev.
func (c *Config) allowedOrigins() []string {
	var out []string
	if u, err := url.Parse(c.app.BaseURL); err == nil && u.Host != "" {
		origin := u.Scheme + "://" + u.Host
		if _, err := parseBrowserOrigin(origin); err == nil && (u.Scheme == "https" || c.app.Environment.normalize() == EnvironmentDev) {
			out = append(out, origin)
		}
	}
	for _, origin := range c.browser.AllowedOrigins {
		if !slices.Contains(out, origin) {
			out = append(out, origin)
		}
	}
	return out
}

func (c *Config) applyBrowserDefaults() {
	c.resolved.origins = c.allowedOrigins()
	c.resolved.apiURL = c.browser.APIURL
	if c.resolved.apiURL == "" {
		if u, err := url.Parse(c.app.BaseURL); err == nil {
			c.resolved.apiURL = u.Scheme + "://" + u.Host
		}
	}
	b := &c.browser.Cookies
	if b.Name == "" {
		b.Name = "goauth_session"
	}
	if b.RefreshName == "" {
		b.RefreshName = "goauth_refresh"
	}
	if b.ChallengeName == "" {
		b.ChallengeName = "_2fa_challenge"
	}
	if b.CSRFName == "" {
		b.CSRFName = "_csrf"
	}
	if b.AdminName == "" {
		b.AdminName = "goauth_admin_session"
	}
	if b.AdminRefreshName == "" {
		b.AdminRefreshName = "goauth_admin_refresh"
	}
	if b.AdminChallengeName == "" {
		b.AdminChallengeName = "_goauth_admin_2fa_challenge"
	}
	if b.AdminCSRFName == "" {
		b.AdminCSRFName = "_goauth_admin_csrf"
	}
	if b.SameSite == 0 {
		b.SameSite = http.SameSiteLaxMode
	}
	c.resolved.cookieSecure = c.resolveCookieSecure()
}

func (c *Config) resolveCookieSecure() bool {
	if c.browser.Cookies.Secure != nil {
		return *c.browser.Cookies.Secure
	}
	u, err := url.Parse(c.resolved.apiURL)
	return c.app.Environment.normalize() != EnvironmentDev || err != nil || u.Scheme != "http"
}

func parseBrowserOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u == nil || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(value, "#") || strings.Contains(u.Hostname(), "*") || strings.TrimSpace(value) != value {
		return nil, errors.New("must be an HTTP or HTTPS origin without credentials, path, query, or fragment")
	}
	if p := u.Port(); p != "" {
		if port, err := strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid origin port")
		}
	}
	return u, nil
}

func (c *Config) validateBrowser() []error {
	if !c.browserEnabled() {
		return nil
	}
	var errs []error
	errs = append(errs, c.validateCORS()...)
	dev := c.app.Environment.normalize() == EnvironmentDev
	u, err := parseBrowserOrigin(c.resolved.apiURL)
	if err != nil {
		// With both unset, App.BaseURL's required issue already explains the
		// missing origin; an APIURL issue for a field never set would mislead.
		if c.browser.APIURL != "" || c.app.BaseURL != "" {
			errs = append(errs, configIssue("Browser.APIURL", ConfigInvalid, "%v, e.g. \"https://api.example.com\"", err))
		}
	} else if !dev && u.Scheme != "https" {
		errs = append(errs, configIssue(
			"Browser.APIURL", ConfigInsecure,
			"must use https:// outside EnvironmentDev"+c.environmentHint(),
		))
	}
	// App.BaseURL's origin is allowed automatically. When BaseURL is missing
	// or invalid its own issue explains the gap; an origin is required here
	// only when BaseURL is set but cannot be used as one.
	if len(c.resolved.origins) == 0 && c.app.BaseURL != "" {
		if _, err := url.Parse(c.app.BaseURL); err == nil {
			errs = append(errs, configIssue(
				"Browser.AllowedOrigins", ConfigRequired,
				"must list at least one frontend origin because App.BaseURL's origin is used only when it is https:// or in EnvironmentDev, e.g. goauth.BrowserConfig{AllowedOrigins: []string{\"https://app.example.com\"}}",
			))
		}
	}
	for index, origin := range c.browser.AllowedOrigins {
		field := fmt.Sprintf("Browser.AllowedOrigins[%d]", index)
		parsed, err := parseBrowserOrigin(origin)
		if err != nil {
			errs = append(errs, configIssue(field, ConfigInvalid, "%v, e.g. \"https://app.example.com\"", err))
		} else if !dev && parsed.Scheme != "https" {
			errs = append(errs, configIssue(field, ConfigInsecure,
				"must use https:// outside EnvironmentDev"+c.environmentHint()))
		}
	}
	b := c.browser.Cookies
	// The browser-binding cookies are named by go-auth alone.
	seen := map[string]bool{"_goauth_browser": true, "__Host-goauth_browser": true, "_goauth_admin_browser": true, "__Host-goauth_admin_browser": true}
	for _, cookie := range []struct {
		field, name string
		hostOnly    bool // challenge and CSRF cookies ignore Domain
	}{
		{"Name", b.Name, false},
		{"RefreshName", b.RefreshName, false},
		{"ChallengeName", b.ChallengeName, true},
		{"CSRFName", b.CSRFName, true},
		{"AdminName", b.AdminName, false},
		{"AdminRefreshName", b.AdminRefreshName, false},
		{"AdminChallengeName", b.AdminChallengeName, true},
		{"AdminCSRFName", b.AdminCSRFName, true},
	} {
		field := "Browser.Cookies." + cookie.field
		if err := (&http.Cookie{Name: cookie.name, Value: "valid", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}).Valid(); err != nil {
			errs = append(errs, configIssue(field, ConfigInvalid, "is not a valid cookie name"))
		}
		if seen[cookie.name] {
			errs = append(errs, configIssue(field, ConfigDuplicate, "duplicates another go-auth cookie name"))
		}
		seen[cookie.name] = true
		if strings.HasPrefix(cookie.name, "__Host-") && (!c.resolved.cookieSecure || (b.Domain != "" && !cookie.hostOnly)) {
			errs = append(errs, configIssue(field, ConfigConflict,
				"a __Host- name requires Secure cookies and no Domain"))
		}
		if strings.HasPrefix(cookie.name, "__Secure-") && !c.resolved.cookieSecure {
			errs = append(errs, configIssue(field, ConfigConflict, "a __Secure- name requires Secure cookies"))
		}
	}
	if err := (&http.Cookie{Name: b.Name, Value: "valid", Domain: b.Domain, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}).Valid(); err != nil {
		errs = append(errs, configIssue("Browser.Cookies.Domain", ConfigInvalid, "is not a valid cookie domain"))
	}
	if b.Domain != "" && u != nil {
		domain := strings.TrimPrefix(b.Domain, ".")
		host := u.Hostname()
		if !strings.EqualFold(host, domain) && !strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(domain)) {
			errs = append(errs, configIssue(
				"Browser.Cookies.Domain", ConfigConflict,
				"must be the Browser.APIURL host or a parent domain of it",
			))
		}
	}
	if b.SameSite != http.SameSiteLaxMode && b.SameSite != http.SameSiteStrictMode && b.SameSite != http.SameSiteNoneMode {
		errs = append(errs, configIssue(
			"Browser.Cookies.SameSite", ConfigUnsupported,
			"must be http.SameSiteLaxMode, http.SameSiteStrictMode or http.SameSiteNoneMode",
		))
	}
	if b.SameSite == http.SameSiteNoneMode && !c.resolved.cookieSecure {
		errs = append(errs, configIssue(
			"Browser.Cookies.SameSite", ConfigConflict,
			"http.SameSiteNoneMode requires Secure cookies, including in EnvironmentDev",
		))
	}
	if !dev && !c.resolved.cookieSecure {
		errs = append(errs, configIssue(
			"Browser.Cookies.Secure", ConfigInsecure,
			"insecure cookies are only allowed in EnvironmentDev; use SecureAlways() or HTTPS origins"+c.environmentHint(),
		))
	}
	return errs
}

func (c *Config) validateCORS() []error {
	var errs []error
	for _, group := range []struct {
		field  string
		values []string
	}{
		{"AllowedHeaders", c.browser.CORS.AllowedHeaders},
		{"ExposedHeaders", c.browser.CORS.ExposedHeaders},
		{"AllowedMethods", c.browser.CORS.AllowedMethods},
	} {
		for index, value := range group.values {
			var candidate CORSConfig
			switch group.field {
			case "AllowedHeaders":
				candidate.AllowedHeaders = []string{value}
			case "ExposedHeaders":
				candidate.ExposedHeaders = []string{value}
			case "AllowedMethods":
				candidate.AllowedMethods = []string{value}
			}
			if candidate.Validate() != nil {
				// Child validation can echo submitted text. Report only its field
				// and rule, including when a malformed name contains a credential.
				message := "is not a valid header name; use an explicit HTTP token"
				if group.field == "AllowedMethods" {
					message = "is not a valid method or is forbidden by browsers"
				}
				errs = append(errs, configIssue(
					fmt.Sprintf("Browser.CORS.%s[%d]", group.field, index), ConfigInvalid, message,
				))
			}
		}
	}
	return errs
}
