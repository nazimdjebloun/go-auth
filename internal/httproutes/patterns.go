package httproutes

// AllRoutes returns every built-in route across all features, whether or not
// the current configuration enables them. Rate-limit configuration is
// validated against it, so a pattern naming a route go-auth never mounts, or
// a route without a limiter, is reported instead of silently ignored.
func AllRoutes() []Route {
	return append([]Route(nil), table...)
}
