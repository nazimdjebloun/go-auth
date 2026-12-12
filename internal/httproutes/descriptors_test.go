package httproutes

import (
	"net/http"
	"reflect"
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

var operationName = regexp.MustCompile(`^[a-z][A-Za-z]*(\.[a-z][A-Za-z]*)*$`)

// Operation names are the SDK's method tree, so each must be unique and no
// name may also be a group of other names: "orgs.members" cannot be both a
// method and the parent of "orgs.members.list".
func TestOperationNamesFormATree(t *testing.T) {
	names := map[string]string{}
	for _, r := range table {
		if !operationName.MatchString(r.Name) {
			t.Errorf("%s: name %q must be dot-separated camelCase words", r.Pattern, r.Name)
		}
		if r.Summary == "" || strings.HasSuffix(r.Summary, ".") {
			t.Errorf("%s: summary %q must be a few words without a final period", r.Pattern, r.Summary)
		}
		if other, ok := names[r.Name]; ok {
			t.Errorf("%s and %s are both named %q", other, r.Pattern, r.Name)
		}
		names[r.Name] = r.Pattern
	}
	for name, pattern := range names {
		for group := name; strings.Contains(group, "."); {
			group = group[:strings.LastIndex(group, ".")]
			if other, ok := names[group]; ok {
				t.Errorf("%q (%s) is also the group of %q (%s)", group, other, name, pattern)
			}
		}
	}
}

// The wire description must fit the method: a body only where one is sent,
// a status that has a body only with a response type, and If-Match only on
// writes.
func TestOperationShapesFitTheirMethods(t *testing.T) {
	for _, r := range table {
		if r.Request != nil && !unsafeMethod(r.Pattern) {
			t.Errorf("%s: a safe method takes no request body", r.Pattern)
		}
		if r.Query != nil && unsafeMethod(r.Pattern) {
			t.Errorf("%s: only reads take query parameters", r.Pattern)
		}
		switch r.Status {
		case 0, http.StatusCreated:
			if r.Response == nil {
				t.Errorf("%s: a %d needs a response type", r.Pattern, r.Status)
			}
		case http.StatusNoContent, http.StatusFound:
			if r.Response != nil {
				t.Errorf("%s: a %d has no JSON body", r.Pattern, r.Status)
			}
		default:
			t.Errorf("%s: unexpected success status %d", r.Pattern, r.Status)
		}
		if r.IfMatch && !unsafeMethod(r.Pattern) {
			t.Errorf("%s: If-Match guards a write", r.Pattern)
		}
		for _, typ := range []reflect.Type{r.Request, r.Query, r.Response} {
			if typ != nil && typ.Kind() != reflect.Struct {
				t.Errorf("%s: %s must be a struct type", r.Pattern, typ)
			}
		}
	}
}
