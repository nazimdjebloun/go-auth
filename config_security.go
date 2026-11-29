package goauth

import (
	"fmt"
	"net/url"
	"sort"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/hasher"
	"github.com/nazimdjebloun/go-auth/port"
)

// SecurityConfig groups password, email-change, email-link, and secret rotation policy.
// Browser transport belongs to BrowserConfig; two-factor policy to TwoFactorConfig.
type SecurityConfig struct {
	PasswordPolicy domain.PasswordPolicy // zero value = 8..128 characters, RequireLetter and RequireDigit

	// AllowEmailChange enables self-service email changes with confirmation
	// from both mailboxes. Disabled by default; a configured mailer is required.
	AllowEmailChange bool

	// InsecureEmailLinks accepts an http:// App.BaseURL outside
	// EnvironmentDev. Every link in go-auth's emails is BaseURL plus a path,
	// so password-reset and invite tokens then travel in plain text; New logs
	// a warning on every start while it is in effect. Left false, NewConfig
	// rejects an http:// BaseURL outside EnvironmentDev when email is
	// configured. EnvironmentDev always accepts http:// links, so the field
	// changes nothing there, nor with an https:// BaseURL.
	//
	// Unlike Browser.Cookies.Insecure, which is refused outside
	// EnvironmentDev, this is allowed in staging and production: a leaked
	// email link exposes one single-use token, a leaked cookie every request.
	InsecureEmailLinks bool
}

// PasswordPepperConfig configures optional, versioned password peppering.
// CurrentVersion selects the key used for new password writes. Zero disables
// peppering for new writes; Keys may still contain non-zero future versions so
// a rolling deployment can preload them before activation.
//
// Each stored password carries its exact pepper version. Keep every key whose
// version is still present in the database until startup validation reports
// that it is no longer needed.
type PasswordPepperConfig struct {
	CurrentVersion uint32
	Keys           map[uint32]string
}

// TwoFactorConfig controls email two-factor policy and code lifetime.
type TwoFactorConfig struct {
	// RequireEmail2FA makes email two-factor mandatory after password or OAuth
	// authentication. Enable/Disable both reject while it is on, so users
	// cannot opt out.
	RequireEmail2FA bool

	// DefaultEnabled seeds User.TwoFactorEnabled at registration. Users can
	// still opt out with Disable; use RequireEmail2FA for the mandatory case.
	DefaultEnabled bool

	// CodeTTL is how long a 2FA login code lives (default 5m). Deliberately
	// shorter than VerificationCodeTTL: a 6-digit code has ~20 fewer bits than
	// the 8-char alphanumeric codes used elsewhere.
	CodeTTL time.Duration

	// DisableAdminTwoFactor turns off the unconditional email two-factor
	// requirement for admin password/OAuth login and privileged HTTP access.
	// Intended for API-only deployments
	// with no email delivery at all — every other email-gated feature
	// (RequireEmailVerification, InviteSignup, RequireEmail2FA, DefaultEnabled)
	// must also be off before a mailer becomes optional; see NewConfig's
	// validation error if one still needs it.
	//
	// The zero value keeps admin-account 2FA on: this is spelled as "Disable"
	// so that forgetting it is the secure outcome.
	DisableAdminTwoFactor bool
}

// WithSecurity groups password, email-change, email-link and secret-rotation settings. A zero-valued
// PasswordPolicy keeps its default — see applyDefaults. Two-factor options are
// separate: see WithTwoFactor. Each call replaces the whole security group.
func WithSecurity(cfg SecurityConfig) Option {
	return Option{func(c *Config) {
		c.security = cfg

	}}
}

// WithTwoFactor groups the email two-factor settings. A zero CodeTTL keeps its
// default. Browser cookie settings, including challenge names, use WithBrowser.
func WithTwoFactor(cfg TwoFactorConfig) Option {
	return Option{func(c *Config) {
		c.twoFactor = cfg
	}}
}

// Secret is the application secret go-auth derives its signing and encryption
// keys from: CSRF tokens, OAuth sign-ins in progress, emailed codes and 2FA
// challenge bindings. Session cookies are hashed without it, so changing it
// signs no one out. The optional password pepper is separate; see
// PasswordHashingConfig.Pepper. Supply secrets from the environment or a
// secrets manager, never from source control.
type Secret struct {
	// Current signs and encrypts everything new. Required: at least 32
	// random bytes, e.g. from openssl rand -base64 32.
	Current string

	// Previous is the secret Current replaced, during a planned rotation.
	// Values signed or encrypted with it keep verifying, so nothing a user
	// started before the rotation breaks. Remove it once your longest code
	// or challenge lifetime has passed. Leave it empty when rotating away
	// from a leaked secret, so nothing signed with that secret is accepted.
	Previous string

	// RotatedAt is when Current took over, the same value on every instance.
	// An emailed code created before it that verifies with neither secret is
	// answered as expired rather than invalid, so the user requests a new one
	// instead of retyping it, and the attempt is not counted. Zero disables
	// that.
	RotatedAt time.Time
}

// WithSecret sets the application secret. It is required.
//
// A planned rotation deploys Current = the new secret and Previous = the old
// one, waits out the longest code lifetime, then removes Previous. After a
// leak, deploy only Current = the new secret and RotatedAt = now.
func WithSecret(secret Secret) Option {
	return Option{func(c *Config) {
		c.secret = secret
	}}
}

func (c *Config) validateSecurity() []error {
	errs := c.emailLinkIssues()
	if err := c.security.PasswordPolicy.ValidateConfig(); err != nil {
		errs = append(errs, configIssue("Security.PasswordPolicy", ConfigInvalid, "%v", err))
	}
	limit, err := passwordInputLimit(c.passwordHasher)
	if err != nil {
		errs = append(errs, err)
	} else if limit > 0 {
		if c.passwordPepper.CurrentVersion == 0 && c.security.PasswordPolicy.MinLength > limit {
			errs = append(errs, configIssue("Security.PasswordPolicy.MinLength", ConfigConflict,
				"cannot fit the selected hasher's %d-byte input limit", limit))
		}
		if c.passwordPepper.CurrentVersion != 0 && limit < 44 {
			errs = append(errs, configIssue(
				"PasswordHashing.Hasher", ConfigConflict,
				"input limit cannot fit the 44-byte password-pepper representation",
			))
		}
	}
	if len(c.secret.Current) == 0 {
		errs = append(errs, configIssue("Secret", ConfigRequired, "required; at least 32 random bytes, e.g. goauth.WithSecret(goauth.Secret{Current: os.Getenv(\"GOAUTH_SECRET\")}) with a value from openssl rand -base64 32"))
	} else if len(c.secret.Current) < 32 {
		errs = append(errs, configIssue(
			"Secret", ConfigRange,
			"must be at least 32 bytes for HMAC-SHA256; generate one with openssl rand -base64 32",
		))
	}
	if c.secret.Previous != "" {
		if len(c.secret.Previous) < 32 {
			errs = append(errs, configIssue("Secret.Previous", ConfigRange, "must be at least 32 bytes, like Current"))
		} else if c.secret.Previous == c.secret.Current {
			errs = append(errs, configIssue("Secret.Previous", ConfigConflict, "must differ from Current; leave it empty when not rotating"))
		}
	}

	return errs
}

func passwordInputLimit(h port.Hasher) (int, error) {
	if h == nil {
		return hasher.BcryptMaxPasswordBytes, nil
	}
	if nilConfigIntegration(h) {
		return 0, configIssue("PasswordHashing.Hasher", ConfigRequired, "is nil")
	}
	limit := 0
	if limiter, ok := h.(port.PasswordInputLimiter); ok {
		limit = limiter.MaxPasswordBytes()
	}
	if limit < 0 {
		return 0, configIssue(
			"PasswordHashing.Hasher", ConfigInvalid,
			"MaxPasswordBytes must not be negative",
		)
	}
	return limit, nil
}
func (c *Config) validateTwoFactor() []error {
	var errs []error
	if c.twoFactor.CodeTTL <= 0 {
		errs = append(errs, configIssue("TwoFactor.CodeTTL", ConfigRange, "must be positive"))
	}
	return errs
}

// validatePasswordHasher checks the hasher settings that do not require
// invoking a consumer-supplied live object. New validates the custom hasher's
// self-identifying output and Compare behavior when it builds the registry.
// A cost below bcrypt.MinCost keeps hasher.New's existing default-cost
// behavior.
func (c *Config) validatePasswordHasher() []error {
	var errs []error
	if c.passwordConcurrency < 0 {
		errs = append(errs, configIssue(
			"PasswordHashing.Concurrency", ConfigRange,
			"must not be negative",
		))
	}
	if c.passwordWorkLimiter != nil && c.passwordWorkLimiter.Limit() == 0 {
		errs = append(errs, configIssue(
			"PasswordHashing.WorkLimiter", ConfigInvalid,
			"must be constructed with hasher.NewWorkLimiter",
		))
	}
	// A custom Hasher makes PasswordHashingConfig.BcryptCost inert.
	if c.passwordHasher == nil && c.bcryptCost > bcrypt.MaxCost {
		errs = append(errs, configIssue("PasswordHashing.BcryptCost", ConfigRange,
			"%d exceeds bcrypt.MaxCost (%d)", c.bcryptCost, bcrypt.MaxCost))
	}
	if err := c.validatePasswordPepper(); err != nil {
		errs = append(errs, err)
	}
	return errs
}
func (c *Config) validatePasswordPepper() error {
	var errs []error
	versions := make([]uint32, 0, len(c.passwordPepper.Keys))
	for version := range c.passwordPepper.Keys {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	for _, version := range versions {
		if version == 0 {
			errs = append(errs, configIssue("PasswordHashing.Pepper.Keys[0]", ConfigInvalid,
				"version 0 is reserved for unpeppered passwords"))
			continue
		}
		if len(c.passwordPepper.Keys[version]) < 32 {
			errs = append(errs, configIssue(fmt.Sprintf("PasswordHashing.Pepper.Keys[%d]", version), ConfigRange,
				"key version %d must be at least 32 bytes", version))
		}
	}
	if c.passwordPepper.CurrentVersion != 0 {
		if _, ok := c.passwordPepper.Keys[c.passwordPepper.CurrentVersion]; !ok {
			errs = append(errs, configIssue("PasswordHashing.Pepper.CurrentVersion", ConfigDependency,
				"version %d has no key in PasswordHashing.Pepper.Keys", c.passwordPepper.CurrentVersion))
		}
	}
	return joinConfigIssues(errs...)
}

func (c *Config) applyTwoFactorDefaults() {
	if c.twoFactor.CodeTTL == 0 {
		c.twoFactor.CodeTTL = 5 * time.Minute
	}
}

func (c *Config) applySecurityDefaults() {
	c.security.PasswordPolicy = c.security.PasswordPolicy.WithDefaults()
}

// applyEmailURLDefaults sets the send-time link check to match the startup
// one, so an email that NewConfig accepted is never dropped for its scheme.
func (c *Config) applyEmailURLDefaults() {
	c.resolved.allowHTTPURLs = c.app.Environment.normalize() == EnvironmentDev || c.security.InsecureEmailLinks
}

// sendsEmail reports whether go-auth can send email: a mailer was given, SMTP
// was configured, or EnvironmentDev defaulted to the log mailer.
func (c *Config) sendsEmail() bool { return c.mailer != nil || c.email != nil }

// plaintextEmailLinks reports whether emails will carry http:// links outside
// EnvironmentDev: the case NewConfig rejects unless InsecureEmailLinks is set,
// and New warns about when it is.
func (c *Config) plaintextEmailLinks() bool {
	if c.app.Environment.normalize() == EnvironmentDev || !c.sendsEmail() {
		return false
	}
	u, err := url.Parse(c.app.BaseURL)
	return err == nil && u.Scheme == "http"
}

// emailLinkIssues rejects an http:// App.BaseURL outside EnvironmentDev, where
// every password-reset and invite link would carry its token in plain text.
// The check runs whatever TemplateProvider renders the email: the link is
// BaseURL plus a path either way.
func (c *Config) emailLinkIssues() []error {
	if !c.plaintextEmailLinks() || c.security.InsecureEmailLinks {
		return nil
	}
	return []error{configIssue("App.BaseURL", ConfigInsecure,
		"is http://, so password-reset and invite emails would carry their tokens in plain text outside EnvironmentDev; "+
			"use an https:// BaseURL, or set goauth.SecurityConfig{InsecureEmailLinks: true} to accept that%s", c.environmentHint())}
}
