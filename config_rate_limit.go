package goauth

import (
	"github.com/nazimdjebloun/go-auth/internal/ratelimitpolicy"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// RateLimitConfig tunes go-auth's per-IP rate limiting. Every zero value
// keeps the built-in behavior, so a config that sets one field changes only
// that field.
type RateLimitConfig struct {
	// Disabled turns rate limiting off, for deployments that limit at a
	// trusted edge instead. The zero value keeps it on, and New logs a
	// warning on every start while it is off.
	Disabled bool

	// Default is the rate for routes with no entry in the built-in table or
	// Routes. Zero keeps 60 requests a minute.
	Default ratelimit.Rate

	// Routes sets rates by ServeMux pattern, such as "POST /auth/login". Each
	// entry replaces the built-in rate for the same route, whatever its
	// wildcard names; every other built-in rate stays. Requests: 0 removes
	// the limit for that route.
	Routes map[string]ratelimit.Rate

	// DisabledRoutes lists ServeMux patterns exempt from counting and from
	// rate-limit headers.
	DisabledRoutes []string

	// Store holds the counters. Nil uses an in-memory store per Auth, or
	// Redis when WithRedis enables RateLimits. A Store set here belongs to
	// the caller: Close leaves it open.
	Store ratelimit.Store

	// IPv6Subnet is the prefix length IPv6 clients are bucketed by, 1 to
	// 128. Zero keeps 64, so one client cannot rotate through its /64.
	IPv6Subnet int
}

// WithRateLimit configures rate limiting. Each call replaces the previous
// one; Routes is merged over the built-in table, never in place of it.
// Proxy settings that decide the client IP are separate: see WithProxy.
func WithRateLimit(cfg RateLimitConfig) Option {
	return Option{func(c *Config) {
		clone := cfg
		if cfg.Routes != nil {
			clone.Routes = make(map[string]ratelimit.Rate, len(cfg.Routes))
			for pattern, rate := range cfg.Routes {
				clone.Routes[pattern] = rate
			}
		}
		clone.DisabledRoutes = append([]string(nil), cfg.DisabledRoutes...)
		c.rateLimitConfig = clone
		// Only a Store the caller supplied is theirs; one New builds is ours
		// to close.
		c.set.rateLimitStore = cfg.Store != nil
	}}
}

func (c *Config) validateRateLimit() []error {
	var errs []error
	if !c.httpRateLimitEnabled() {
		return nil
	}
	rl := c.rateLimit
	if _, err := ratelimitpolicy.New(&ratelimitpolicy.Config{Routes: rl.Routes}); err != nil {
		if duplicates := duplicateRateRouteIssues(rl.Routes); len(duplicates) > 0 {
			errs = append(errs, duplicates...)
		} else {
			errs = append(errs, configIssue("RateLimit.Routes", ConfigInvalid,
				"contains an invalid or conflicting ServeMux pattern"))
		}
	}
	if _, err := ratelimitpolicy.New(&ratelimitpolicy.Config{DisabledRoutes: rl.DisabledRoutes}); err != nil {
		errs = append(errs, configIssue("RateLimit.DisabledRoutes", ConfigInvalid,
			"contains an invalid or conflicting ServeMux pattern"))
	}
	errs = append(errs, libraryRateRouteIssues(rl.Routes, rl.DisabledRoutes)...)
	// A nil Store requests a per-Auth in-memory store. New creates it only
	// after all fallible startup work succeeds.
	if err := validateRate("RateLimit.Default", rl.Default, false); err != nil {
		errs = append(errs, err)
	}
	for _, rate := range rl.Routes {
		if err := validateRate("RateLimit.Routes", rate, true); err != nil {
			errs = append(errs, err)
		}
	}
	if rl.IPv6Subnet < 1 || rl.IPv6Subnet > 128 {
		errs = append(errs, configIssue("RateLimit.IPv6Subnet", ConfigRange,
			"must be between 1 and 128, got %d", rl.IPv6Subnet))
	}
	return errs
}
func validateRate(field string, r ratelimit.Rate, allowZero bool) error {
	var errs []error
	requestsField, windowField := field, field
	if field == "RateLimit.Default" {
		requestsField, windowField = field+".Requests", field+".Window"
	}
	if r.Requests < 0 || (r.Requests == 0 && !allowZero) {
		errs = append(errs, configIssue(requestsField, ConfigRange,
			"must be positive, got %d", r.Requests))
	}
	if r.Requests == 0 && allowZero {
		return nil // explicitly disabled; Window is irrelevant
	}
	if r.Window <= 0 {
		errs = append(errs, configIssue(windowField, ConfigRange,
			"must be positive, got %s", r.Window))
	}
	return joinConfigIssues(errs...)
}

// applyRateLimitDefaults resolves the policy the middleware runs on from
// RateLimitConfig and ProxyConfig. It rebuilds from those inputs on every
// pass, so revalidation after a later option sees the same result.
func (c *Config) applyRateLimitDefaults() {
	in := c.rateLimitConfig
	rl := ratelimitpolicy.Defaults()
	rl.Enabled = !in.Disabled
	if in.Default != (ratelimit.Rate{}) {
		rl.Default = in.Default
	}
	if in.IPv6Subnet != 0 {
		rl.IPv6Subnet = in.IPv6Subnet
	}
	// A caller's route replaces the built-in entry for the same route even
	// when the wildcard names differ, so "DELETE /admin/users/{id}" replaces
	// "DELETE /admin/users/{userID}". Two caller entries for one route both
	// stay, and validation reports them as duplicates.
	shapes := make(map[string]bool, len(in.Routes))
	for pattern := range in.Routes {
		shapes[routeShape(pattern)] = true
	}
	for pattern := range rl.Routes {
		if shapes[routeShape(pattern)] {
			delete(rl.Routes, pattern)
		}
	}
	for pattern, rate := range in.Routes {
		rl.Routes[pattern] = rate
	}
	rl.DisabledRoutes = append([]string(nil), in.DisabledRoutes...)
	rl.Store = in.Store
	rl.TrustedIPs = append([]string(nil), c.proxy.TrustedIPs...)
	rl.IPAddressHeader = c.proxy.IPAddressHeader
	c.rateLimit = rl
}
