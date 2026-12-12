package httproutes

// AllRoutes returns every built-in route across all features, whether or not
// the current configuration enables them. Rate-limit configuration is
// validated against it, so a pattern naming a route go-auth never mounts, or
// a route without a limiter, is reported instead of silently ignored.
func AllRoutes() []Route {
	return append([]Route(nil), table...)
}

// AllFeatures turns every feature on: the features that mount AllRoutes.
func AllFeatures() Features {
	return Features{
		EmailChange: true, OrgPermissions: true, OrgPermissionManagement: true,
		AppPermissions: true, AppPermissionManagement: true, EmailRegistration: true,
		Invite: true, OAuth: true, Organizations: true,
	}
}

// Routes returns the routes the features mount, in table order: the routes
// Build serves.
func Routes(features Features) []Route {
	var mounted []Route
	for _, route := range table {
		if features.enabled(route.Feature) {
			mounted = append(mounted, route)
		}
	}
	return mounted
}
