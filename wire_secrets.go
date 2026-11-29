package goauth

import (
	"fmt"

	"github.com/nazimdjebloun/go-auth/hasher"
	"github.com/nazimdjebloun/go-auth/hasher/registry"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/keyring"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

// prepareConfig clones and checks the caller's config before New mutates its
// resolved defaults. The returned copy shares only consumer-owned live objects.
func prepareConfig(in *Config) (Config, keyring.Keys, error) {
	cfg, err := resolveConfig(in)
	if err != nil {
		return Config{}, keyring.Keys{}, err
	}
	if cfg.app.Environment.normalize() == EnvironmentDev && cfg.logger != nil {
		cfg.logger.Warn("goauth: running in dev environment", "cookie_secure", cfg.resolved.cookieSecure)
	}
	if cfg.plaintextEmailLinks() && cfg.logger != nil {
		cfg.logger.Warn("goauth: email links use http:// outside dev — password-reset and invite tokens travel in plain text",
			"base_url", cfg.app.BaseURL, "fix", "serve the app from an https:// App.BaseURL and remove Security.InsecureEmailLinks")
	}
	keys := keyring.Derive([]byte(cfg.secret.Current))
	if cfg.secret.Previous != "" {
		previous := keyring.Derive([]byte(cfg.secret.Previous))
		keys.Previous = &previous
	}
	cfg.csrf = nil
	if cfg.browserEnabled() {
		applyCSRFTokenDefaults(&cfg, keys)
	}
	return cfg, keys, nil
}

// resolveConfig shares final defaulting and validation between startup and
// configuration inspection, without deriving keys or opening stores.
func resolveConfig(in *Config) (Config, error) {
	if in == nil {
		return Config{}, joinConfigIssues(configIssue("Config", ConfigRequired,
			"is nil; build one with goauth.NewConfig(goauth.WithApp(...), ...)"))
	}
	cfg := in.clone()
	if !cfg.resolved.validated {
		return Config{}, joinConfigIssues(configIssue("Config", ConfigInvalid,
			"was not built by NewConfig; construct it with goauth.NewConfig(goauth.WithApp(...), ...) "+
				"so required fields and security settings are validated",
		))
	}
	// Resolve the clone's defaults again (clone drops resolved state such as
	// the rate-limit policy) and validate it before deriving keys or opening
	// stores, so startup never trusts a config it did not check itself.
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("goauth: invalid configuration: %w", err)
	}
	return cfg, nil
}

// buildPasswordHasher keeps prefix-based verifier selection and independently
// derived, versioned pepper keys together in the startup sequence.
func buildPasswordHasher(cfg *Config) (*service.PasswordHasher, map[uint32][]byte, error) {
	// The legacy bcrypt verifier stays at cost 12 even when a custom current
	// hasher is configured. Stored hashes select their verifier by prefix.
	const defaultBcryptCost = 12
	currentHasher := cfg.passwordHasher
	if currentHasher == nil {
		cost := defaultBcryptCost
		if cfg.bcryptCost > 0 {
			cost = cfg.bcryptCost
		}
		currentHasher = hasher.New(cost)
	}
	limiter := cfg.passwordWorkLimiter
	if limiter == nil {
		var err error
		limiter, err = hasher.NewWorkLimiter(cfg.passwordConcurrency)
		if err != nil {
			return nil, nil, fmt.Errorf("goauth: password work limiter: %w", err)
		}
	}
	passwordRegistry, err := registry.NewWithWorkLimiter(currentHasher, limiter, hasher.New(defaultBcryptCost))
	if err != nil {
		return nil, nil, fmt.Errorf("goauth: building password hasher registry: %w", err)
	}
	passwordPepperKeys := make(map[uint32][]byte, len(cfg.passwordPepper.Keys))
	for version, secret := range cfg.passwordPepper.Keys {
		passwordPepperKeys[version] = keyring.DerivePasswordPepper([]byte(secret))
	}
	passwordHasher, err := service.NewPasswordHasher(passwordRegistry, cfg.passwordPepper.CurrentVersion, passwordPepperKeys)
	if err != nil {
		return nil, nil, fmt.Errorf("goauth: building password hasher: %w", err)
	}
	return passwordHasher, passwordPepperKeys, nil
}

// applyCSRFTokenDefaults builds the mandatory browser protection settings.
func applyCSRFTokenDefaults(cfg *Config, keys keyring.Keys) {
	cfg.csrf = &httpmw.CSRFTokenConfig{

		CookieSecure: cfg.resolved.cookieSecure, CookieSameSite: cfg.browser.Cookies.SameSite,
		CookieName: cfg.browser.Cookies.CSRFName, AdminCookieName: cfg.browser.Cookies.AdminCSRFName,
		Secret: keys.CSRF, PreviousSecret: previousKey(keys, func(k *keyring.Keys) []byte { return k.CSRF }), Logger: cfg.logger,
	}
}

// previousKey returns one purpose key of the previous secret, or nil when no
// previous secret is configured.
func previousKey(keys keyring.Keys, pick func(*keyring.Keys) []byte) []byte {
	if keys.Previous == nil {
		return nil
	}
	return pick(keys.Previous)
}

// previousKeys is previousKey as a list, empty when no previous secret is
// configured, for constructors that take optional extra keys.
func previousKeys(keys keyring.Keys, pick func(*keyring.Keys) []byte) [][]byte {
	if key := previousKey(keys, pick); key != nil {
		return [][]byte{key}
	}
	return nil
}
