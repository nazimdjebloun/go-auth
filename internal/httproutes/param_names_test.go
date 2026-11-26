package httproutes

import (
	"regexp"
	"testing"
)

// Custom routers populate PathValue by name, so every built-in route names
// the same thing the same way: the entity, then "ID".
func TestPathParameterNamesFollowOneConvention(t *testing.T) {
	allowed := map[string]bool{
		"userID": true, "sessionID": true, "orgID": true, "inviteID": true,
		"roleID": true, "requestID": true, "provider": true,
	}
	wildcard := regexp.MustCompile(`\{([^}.]+)(?:\.\.\.)?\}`)
	for _, route := range AllRoutes() {
		for _, match := range wildcard.FindAllStringSubmatch(route.Pattern, -1) {
			if name := match[1]; name != "$" && !allowed[name] {
				t.Errorf("%s: path parameter {%s} does not follow the naming convention", route.Pattern, name)
			}
		}
	}
}
