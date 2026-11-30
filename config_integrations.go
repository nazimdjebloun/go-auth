package goauth

import (
	"fmt"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/mailer"
	"github.com/nazimdjebloun/go-auth/port"
)

// EmailConfig and TLSMode live in the mailer package, beside the SMTP client
// that reads them — the same place every other port implementation keeps its
// own config. They are aliased here because WithEmail takes an EmailConfig,
// so goauth.EmailConfig is the name a consumer writes.
type EmailConfig = mailer.Config

// TLSMode selects the SMTP transport security mode.
type TLSMode = mailer.TLSMode

// TLSStart and the following values select SMTP transport security.
const (
	TLSStart    = mailer.TLSStart
	TLSImplicit = mailer.TLSImplicit
	TLSNone     = mailer.TLSNone
)

// AuditConfig controls audit logging behavior.
type AuditConfig struct {
	Enabled       bool
	FailureMode   audit.FailureMode
	RetentionDays int           // days of audit rows to retain; 0 = keep forever
	Workers       int           // dispatcher workers, default 3
	BatchSize     int           // dispatch batch size, default 50
	FlushInterval time.Duration // dispatch poll interval, default 100ms
	Sinks         []audit.EventSink

	// EnqueueFailureMode resolves the enqueue failure mode per event.
	// Nil = fail-open for every event (the default): a failed durable write
	// never takes authentication down. See audit.Record.
	EnqueueFailureMode audit.EnqueueFailureModeResolver

	// Outbox delivery tuning. Defaults in audit.defaultConfig.
	MaxAttempts   int           // attempts before dead-lettering (default 10)
	ClaimLease    time.Duration // claim lease; must exceed each sink's declared max batch time (default 10m)
	OutboxMaxAge  time.Duration // pending-row age bound (default 7d)
	DeadLetterTTL time.Duration // dead-letter evidence window (default 7d)
	OutboxMaxRows int           // emergency backlog valve (default 100000)
}

func (c *Config) applyMailerDefaults() {
	// In dev, an unconfigured mailer defaults to the log driver instead of
	// silently no-oping every send — but only when neither WithMailer nor
	// WithEmail was called; an explicit choice is never overridden.
	if c.mailer == nil && c.email == nil && c.app.Environment.normalize() == EnvironmentDev {
		c.mailer = mailer.NewLog(c.logger)
	}
}

// WithEmail configures SMTP email delivery (transport only).
func WithEmail(cfg EmailConfig) Option {
	return Option{func(c *Config) {
		c.email = &cfg
	}}
}

// WithMailer provides a custom mailer implementation. It sends every email,
// so it cannot be combined with WithEmail.
func WithMailer(m port.Mailer) Option {
	return Option{func(c *Config) {
		c.mailer = m
	}}
}

// WithTemplates provides a custom email template provider.
// When set, the provider's Render method is called for every email instead of
// the built-in default templates.
func WithTemplates(p port.TemplateProvider) Option {
	return Option{func(c *Config) {
		c.templates = p
	}}
}

// WithProvider registers an OAuth provider.
// The provider's Name() must be non-empty and unique across all registered providers.
// Nil providers are rejected.
func WithProvider(p port.OAuthProvider) Option {
	return Option{func(c *Config) {
		c.providers = append(c.providers, p)
	}}
}

// WithAudit configures audit logging. Each call replaces the previous one, so
// repeating it never registers a sink twice. Sinks require Enabled.
func WithAudit(cfg AuditConfig) Option {
	return Option{func(c *Config) {
		c.audit = cfg
	}}
}

func (c *Config) validateMailer() []error {
	var errs []error
	// The dev log mailer is installed only without WithEmail, so this fires
	// only for a mailer the consumer chose.
	if c.mailer != nil && c.email != nil {
		errs = append(errs, configIssue("Email", ConfigConflict,
			"conflicts with WithMailer, which sends every email, so these SMTP settings would be ignored; "+
				"remove WithEmail, or remove WithMailer to send through SMTP"))
	}
	if len(c.audit.Sinks) > 0 && !c.audit.Enabled {
		errs = append(errs, configIssue("Audit.Sinks", ConfigDependency,
			"requires Audit.Enabled; with audit off no event reaches a sink"))
	}
	// SMTP fields only matter when go-auth builds the mailer itself; a custom
	// Mailer owns its own transport config.
	if c.email != nil && c.mailer == nil {
		e := c.email
		if e.Host == "" {
			errs = append(errs, configIssue("Email.Host", ConfigRequired, "required; the SMTP server host"))
		}
		if e.Port <= 0 || e.Port > 65535 {
			errs = append(errs, configIssue("Email.Port", ConfigRange,
				"must be between 1 and 65535, got %d", e.Port))
		}
		if e.From == "" {
			errs = append(errs, configIssue("Email.From", ConfigRequired, "required, e.g. \"Acme <no-reply@example.com>\""))
		} else if _, err := mail.ParseAddress(e.From); err != nil {
			errs = append(errs, configIssue("Email.From", ConfigInvalid, "is not a valid address, e.g. \"Acme <no-reply@example.com>\""))
		}
		if (e.User == "") != (e.Pass == "") {
			errs = append(errs, configIssue("Email", ConfigConflict, "User and Pass must both be set or both be empty"))
		}
		if e.TLS < TLSStart || e.TLS > TLSNone {
			errs = append(
				errs,
				configIssue("Email.TLS", ConfigUnsupported,
					"must be TLSStart, TLSImplicit or TLSNone, got %d", e.TLS),
			)
		}
		if e.TLS == TLSNone && c.app.Environment.normalize() != EnvironmentDev {
			errs = append(errs, configIssue(
				"Email.TLS", ConfigInsecure,
				"TLSNone is only allowed in EnvironmentDev; use TLSStart or TLSImplicit"+c.environmentHint(),
			))
		}
	}
	return errs
}

// oauthProviderNameIssue explains why a provider name cannot be the {provider}
// segment of the OAuth routes, or returns "". The name is matched against
// one path segment, so it cannot contain a slash or be a dot segment, and it
// cannot be "providers": GET /auth/oauth/providers lists providers, so
// sign-in for a provider of that name could never start.
func oauthProviderNameIssue(name string) string {
	switch {
	case strings.Contains(name, "/"):
		return fmt.Sprintf("%q contains a slash; the name is one path segment of /auth/oauth/{provider}", name)
	case name == "." || name == "..":
		return fmt.Sprintf("%q is a dot segment, which URL paths resolve away", name)
	case name == "providers":
		return `"providers" is reserved; GET /auth/oauth/providers lists the providers, so sign-in for one of that name could never start`
	}
	return ""
}

func (c *Config) validateProviders() []error {
	var errs []error
	seen := map[string]bool{}
	for index, p := range c.providers {
		field := fmt.Sprintf("Providers[%d]", index)
		if nilConfigIntegration(p) {
			errs = append(errs, configIssue(field, ConfigRequired, "is nil; WithProvider received a nil provider"))
			continue
		}
		name := p.Name()
		if name == "" {
			errs = append(errs, configIssue(field+".Name", ConfigRequired, "required; the provider's Name() returned an empty string"))
			continue
		}
		if issue := oauthProviderNameIssue(name); issue != "" {
			errs = append(errs, configIssue(field+".Name", ConfigInvalid, issue))
		}
		if seen[name] {
			errs = append(errs, configIssue(field+".Name", ConfigDuplicate, "duplicates another provider's name"))
		}
		seen[name] = true
		if cfg, ok := p.(interface{ OAuth2Config() *oauth2.Config }); ok {
			c := cfg.OAuth2Config()
			if c == nil {
				errs = append(errs, configIssue(field, ConfigRequired, "OAuth2Config() returned nil"))
				continue
			}
			if c.ClientID == "" {
				errs = append(errs, configIssue(field+".ClientID", ConfigRequired, "required; the OAuth client ID issued by the provider"))
			}
			if c.ClientSecret == "" {
				errs = append(errs, configIssue(field+".ClientSecret", ConfigRequired, "required; the OAuth client secret issued by the provider"))
			}
		}
	}
	return errs
}

// mailerReasons lists which enabled features require a Mailer or Email
// config, by the exported field name a consumer would recognize. Empty means
// no configured feature sends email, so the mailer is genuinely optional.
func (c *Config) mailerReasons() []string {
	var reasons []string
	if c.security.AllowEmailChange {
		reasons = append(reasons, "email changes")
	}
	if c.registration.InviteSignup {
		reasons = append(reasons, "InviteSignup")
	}
	if c.registration.RequireEmailVerification {
		reasons = append(reasons, "RequireEmailVerification")
	}
	if c.twoFactor.RequireEmail2FA {
		reasons = append(reasons, "RequireEmail2FA")
	}
	if c.twoFactor.DefaultEnabled {
		reasons = append(reasons, "DefaultEnabled")
	}
	if !c.twoFactor.DisableAdminTwoFactor {
		reasons = append(reasons, "AdminLogin two-factor (set DisableAdminTwoFactor to opt out)")
	}
	return reasons
}
