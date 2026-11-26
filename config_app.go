package goauth

import (
	"log/slog"
	"net/url"
	"time"
)

// Environment identifies the deployment environment.
type Environment string

// EnvironmentDev and the following values identify deployment environments.
const (
	EnvironmentDev     Environment = "dev"
	EnvironmentStaging Environment = "staging"
	EnvironmentProd    Environment = "prod"
)

// normalize maps aliases to the canonical values. An unset environment selects
// EnvironmentProd; the field itself stays empty so validation can say so.
func (e Environment) normalize() Environment {
	switch string(e) {
	case "":
		return EnvironmentProd
	case "development":
		return EnvironmentDev
	case "production":
		return EnvironmentProd
	default:
		return e
	}
}

// AppConfig groups the identity-level settings for the application instance.
type AppConfig struct {
	Name        string         // app name displayed in emails
	BaseURL     string         // application links; required for browser, mail or provider integrations
	Database    DatabaseConfig // database connection
	Environment Environment    // deployment environment (dev, staging, prod)
}

// WithApp configures app-level identity settings.
func WithApp(cfg AppConfig) Option {
	return func(c *Config) {
		c.app = cfg
	}
}

// WithLogger sets the structured logger.
func WithLogger(logger *slog.Logger) Option {
	return func(c *Config) {
		c.logger = logger
	}
}
func (c *Config) validateApp() []error {
	var errs []error
	if c.app.Name == "" {
		errs = append(errs, configIssue("App.Name", ConfigRequired, "required; the application name shown in emails, e.g. goauth.AppConfig{Name: \"Acme\"}"))
	}
	needsBaseURL := c.browserEnabled() || c.mailer != nil || c.email != nil || len(c.providers) > 0
	if c.app.BaseURL == "" && needsBaseURL {
		errs = append(errs, configIssue("App.BaseURL", ConfigRequired, "required for browser mode, email and OAuth providers; the application URL used to build links, e.g. goauth.AppConfig{BaseURL: \"http://localhost:3000\"}"))
	} else if c.app.BaseURL != "" {
		if parsedURL, err := url.Parse(c.app.BaseURL); err != nil ||
			(parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" ||
			parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
			errs = append(errs, configIssue("App.BaseURL", ConfigInvalid, "must be an http:// or https:// URL with a host, e.g. \"https://app.example.com\""))
		}
	}
	switch c.app.Environment.normalize() {
	case EnvironmentDev, EnvironmentStaging, EnvironmentProd:
	default:
		errs = append(errs, configIssue("App.Environment", ConfigUnsupported,
			"must be EnvironmentDev, EnvironmentStaging or EnvironmentProd"))
	}
	return errs
}

// environmentHint explains an environment-dependent issue when App.Environment
// was left unset, so a localhost setup learns why production rules apply.
func (c *Config) environmentHint() string {
	if c.app.Environment != "" {
		return ""
	}
	return "; App.Environment is unset and defaults to EnvironmentProd, so set goauth.AppConfig{Environment: goauth.EnvironmentDev} for local development"
}

// WithStartupTimeout bounds SQL/schema/Redis construction and permission sync.
// Zero selects the ten-second default; negative durations are invalid.
func WithStartupTimeout(timeout time.Duration) Option {
	return func(c *Config) { c.startupTimeout = timeout }
}
func (c *Config) validateStartupTimeout() []error {
	if c.startupTimeout <= 0 {
		return []error{configIssue("StartupTimeout", ConfigInvalid, "must be positive")}
	}
	return nil
}
