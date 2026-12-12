package httproutes

import (
	"regexp"
	"strings"
	"testing"
)

// Each description must be complete and consistent with its pattern, since
// the middleware is derived from it.
func TestRouteDescriptionsAreConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range table {
		if seen[r.Pattern] {
			t.Errorf("%s is described twice", r.Pattern)
		}
		seen[r.Pattern] = true

		if (r.handle == nil) == (r.oauth == nil) {
			t.Errorf("%s: needs exactly one of handle and oauth", r.Pattern)
		}
		if (r.Auth == AuthOptional) != (r.optional != nil) {
			t.Errorf("%s: optional is set exactly for AuthOptional routes", r.Pattern)
		}
		if r.Permission.Scope != NoScope && r.Auth != AuthSession {
			t.Errorf("%s: a permission check needs a verified session", r.Pattern)
		}
		if r.Permission.Scope == OrgScope && !strings.Contains(r.Pattern, "{orgID}") {
			t.Errorf("%s: an organization permission needs the {orgID} path parameter", r.Pattern)
		}
		if r.Permission.Scope != OrgScope && r.Permission.Fallback != OrgMember {
			t.Errorf("%s: only organization permissions have a fallback role", r.Pattern)
		}
		if r.CSRFExempt && !unsafeMethod(r.Pattern) {
			t.Errorf("%s: only routes with an unsafe method can be CSRF exempt", r.Pattern)
		}
		if admin := strings.Contains(r.Pattern, " /admin/"); admin && r.Permission.Scope != AppScope {
			t.Errorf("%s: an /admin/ route needs an application permission", r.Pattern)
		}
	}
}

var methodPattern = regexp.MustCompile(`^(GET|HEAD|OPTIONS) `)

func unsafeMethod(pattern string) bool { return !methodPattern.MatchString(pattern) }
