package goauth

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/internal/routepattern"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// libraryRateRouteIssues catches rate-limit patterns that look like a
// misspelled go-auth route. ServeMux accepts any well-formed pattern, so a typo
// such as "POST /auth/logn" would otherwise never match and leave login on its
// default limit without a word. Applications may register their own routes
// under /auth/ and /admin/ too, so a pattern there is rejected only when it
// matches no rate-limited go-auth route and is a near miss of one, or when it
// names a go-auth route that has no rate limiter. Anything else is treated as
// an application route, which configuration cannot see.
//
// Unlike other configuration issues, these name the submitted pattern: a route
// pattern is not a secret, and without it a table of overrides gives no clue
// which entry is wrong. It is quoted and truncated, so it cannot inject lines.
func libraryRateRouteIssues(routes map[string]ratelimit.Rate, disabled []string) []error {
	var errs []error
	patterns := make([]string, 0, len(routes))
	for pattern := range routes {
		patterns = append(patterns, pattern)
	}
	sort.Strings(patterns)
	for _, pattern := range patterns {
		if message := libraryRatePatternProblem(pattern); message != "" {
			errs = append(errs, configIssue(fmt.Sprintf("RateLimit.Routes[%s]", quotePattern(pattern)), ConfigInvalid, "%s", message))
		}
	}
	for index, pattern := range disabled {
		if message := libraryRatePatternProblem(pattern); message != "" {
			errs = append(errs, configIssue(fmt.Sprintf("RateLimit.DisabledRoutes[%d]", index), ConfigInvalid, "%s %s", quotePattern(pattern), message))
		}
	}
	return errs
}

// libraryRatePatternProblem returns an empty string for patterns outside
// /auth/ and /admin/, invalid patterns (reported separately), patterns that
// overlap a rate-limited go-auth route, and patterns not close to any go-auth
// route, which are taken to be the application's own.
func libraryRatePatternProblem(pattern string) string {
	method, host, path := splitRoutePattern(pattern)
	if !libraryPath(path) {
		return ""
	}
	builtins := libraryRoutes()
	for _, route := range builtins {
		if route.Pattern != pattern && (route.method != method || route.host != host || wildcardShape(route.path) != wildcardShape(path)) {
			continue
		}
		if route.RateLimited() {
			return "" // the built-in table and most overrides name a route exactly
		}
		// go-auth registers this route itself, so it cannot be the
		// application's, and it has no limiter for the entry to configure.
		return "names a go-auth route without a rate limiter, so the entry never applies"
	}
	own, err := routepattern.New(map[string]bool{pattern: true})
	if err != nil {
		return ""
	}
	for _, route := range builtins {
		if route.RateLimited() && route.overlaps(own, method, host, path) {
			return ""
		}
	}
	if suggestion := closestLibraryRoute(pattern); suggestion != "" {
		return fmt.Sprintf("matches no rate-limited go-auth route (did you mean %q?)", suggestion)
	}
	return ""
}

// quotePattern quotes a submitted pattern for a diagnostic, bounded in length.
func quotePattern(pattern string) string {
	const limit = 120
	if len(pattern) > limit {
		return strconv.Quote(pattern[:limit]) + "..."
	}
	return strconv.Quote(pattern)
}

type libraryRoute struct {
	httproutes.Route
	method, host, path string
	matcher            *routepattern.Matcher[bool]
}

// libraryRoutes compiles the built-in route patterns once per process.
var libraryRoutes = sync.OnceValue(func() []libraryRoute {
	all := httproutes.AllRoutes()
	compiled := make([]libraryRoute, 0, len(all))
	for _, route := range all {
		matcher, err := routepattern.New(map[string]bool{route.Pattern: true})
		if err != nil {
			panic(fmt.Sprintf("goauth: built-in route %q: %v", route.Pattern, err))
		}
		method, host, path := splitRoutePattern(route.Pattern)
		compiled = append(compiled, libraryRoute{Route: route, method: method, host: host, path: path, matcher: matcher})
	}
	return compiled
})

// overlaps reports whether some request matches both own and the built-in
// route. It tries a representative request for each side, which covers broad
// patterns containing a built-in route and narrow ones inside it.
func (route libraryRoute) overlaps(own *routepattern.Matcher[bool], method, host, path string) bool {
	if _, _, ok := own.Match(sampleRouteRequest(route.method, route.host, route.path)); ok {
		return true
	}
	if method == "" {
		method = route.method
	}
	_, _, ok := route.matcher.Match(sampleRouteRequest(method, host, path))
	return ok
}

// splitRoutePattern splits "[METHOD ][HOST]/PATH" as ServeMux parses it.
func splitRoutePattern(pattern string) (method, host, path string) {
	rest := strings.TrimSpace(pattern)
	if i := strings.IndexAny(rest, " \t"); i >= 0 && !strings.Contains(rest[:i], "/") {
		method, rest = rest[:i], strings.TrimLeft(rest[i:], " \t")
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	return method, host, path
}

// duplicateRateRouteIssues reports Routes keys that differ only in wildcard
// names. ServeMux treats them as one route and refuses to register both, which
// happens when a copy of the default table gains an entry spelled with other
// names, such as "DELETE /admin/users/{id}" beside "DELETE /admin/users/{userID}".
func duplicateRateRouteIssues(routes map[string]ratelimit.Rate) []error {
	patterns := make([]string, 0, len(routes))
	for pattern := range routes {
		patterns = append(patterns, pattern)
	}
	sort.Strings(patterns)
	first := map[string]string{}
	var errs []error
	for _, pattern := range patterns {
		shape := routeShape(pattern)
		if other, seen := first[shape]; seen {
			errs = append(errs, configIssue(fmt.Sprintf("RateLimit.Routes[%s]", quotePattern(pattern)), ConfigInvalid,
				"names the same route as %s; wildcard names do not tell routes apart, so keep one entry", quotePattern(other)))
			continue
		}
		first[shape] = pattern
	}
	return errs
}

// routeShape identifies the route a pattern names regardless of its wildcard
// names.
func routeShape(pattern string) string {
	method, host, path := splitRoutePattern(pattern)
	return method + " " + host + wildcardShape(path)
}

// wildcardShape erases wildcard names, so "/sessions/{id}" and
// "/sessions/{sessionID}" compare as the same route.
func wildcardShape(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if segment != "{$}" && strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if strings.HasSuffix(segment, "...}") {
				segments[i] = "{...}"
			} else {
				segments[i] = "{}"
			}
		}
	}
	return strings.Join(segments, "/")
}

func libraryPath(path string) bool {
	return path == "/auth" || strings.HasPrefix(path, "/auth/") || path == "/admin" || strings.HasPrefix(path, "/admin/")
}

// sampleRouteRequest builds a request that pattern matches, filling each
// wildcard segment with a placeholder.
func sampleRouteRequest(method, host, path string) *http.Request {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		switch {
		case segment == "{$}":
			segments[i] = ""
		case strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}"):
			segments[i] = "x"
		}
	}
	if method == "" {
		method = http.MethodGet
	}
	if host == "" {
		host = "example.com"
	}
	return &http.Request{Method: method, Host: host, URL: &url.URL{Path: strings.Join(segments, "/")}}
}

// closestLibraryRoute suggests a rate-limited built-in route within a few
// edits of pattern, or "" when none is that close. The allowed distance grows
// with the pattern's length, so short patterns don't attract unrelated
// suggestions. A different method on the same path does not count: an
// application may serve its own GET page where go-auth handles POST.
func closestLibraryRoute(pattern string) string {
	_, _, path := splitRoutePattern(pattern)
	best, bestDistance := "", min(4, max(2, len(pattern)/6))+1
	for _, route := range libraryRoutes() {
		if !route.RateLimited() || route.path == path {
			continue
		}
		distance := editDistance(pattern, route.Pattern)
		if distance < bestDistance || (distance == bestDistance && route.Pattern < best) {
			best, bestDistance = route.Pattern, distance
		}
	}
	return best
}

func editDistance(a, b string) int {
	previous := make([]int, len(b)+1)
	current := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}
