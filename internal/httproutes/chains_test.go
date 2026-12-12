package httproutes

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/handler"
)

var updateChains = flag.Bool("update", false, "rewrite testdata/chains.golden")

// marker stands in for one middleware so a chain can be read back in order.
type marker struct {
	name string
	next http.Handler
}

func (m marker) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.next.ServeHTTP(w, r) }

func mark(name string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler { return marker{name, next} }
}

var closure = regexp.MustCompile(`(\(\*\w+\)\.\w+)\.func\d+$`)

// describe lists a route's middleware, outermost first, then its handler.
func describe(h http.Handler) string {
	var parts []string
	for {
		m, ok := h.(marker)
		if !ok {
			break
		}
		parts = append(parts, m.name)
		h = m.next
	}
	name := fmt.Sprintf("%T", h)
	var fn any
	switch b := h.(type) {
	case http.HandlerFunc:
		fn = b
	case bound:
		fn = b.fn
	case boundOAuth:
		fn = b.fn
	}
	if fn != nil {
		name = runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
		name = strings.TrimPrefix(name, "github.com/nazimdjebloun/go-auth/internal/")
		name = strings.TrimSuffix(name, "-fm")
		// A closure's name depends on where the compiler inlined it; keep
		// only the method that returned it.
		if m := closure.FindStringSubmatch(name); m != nil {
			name = "closure from " + m[1]
		}
	}
	return strings.Join(append(parts, name), " > ")
}

var allFeatures = AllFeatures()

// A feature added to Features must be on in AllFeatures.
func TestAllFeaturesTurnsEveryFeatureOn(t *testing.T) {
	v := reflect.ValueOf(AllFeatures())
	for i := range v.NumField() {
		if !v.Field(i).Bool() {
			t.Errorf("AllFeatures leaves %s off", v.Type().Field(i).Name)
		}
	}
}

func markedMiddleware(withOperations bool) Middleware {
	mw := Middleware{
		AuthPending: mark("pending"),
		CORS:        mark("cors"), RateLimit: mark("ratelimit"), CSRFToken: mark("csrftoken"), CSRF: mark("csrf"),
		Auth: mark("auth"), Admin: mark("admin"),
		OrgMember: mark("orgmember"), OrgAdmin: mark("orgadmin"), OrgOwner: mark("orgowner"),
	}
	if withOperations {
		mw.AppOperation = func(key string) func(http.Handler) http.Handler { return mark("app:" + key) }
		mw.OrgOperation = func(key string) func(http.Handler) http.Handler { return mark("org:" + key) }
	}
	return mw
}

func chains(features Features, mw Middleware) map[string]string {
	out := map[string]string{}
	for _, e := range Build(features, &handler.Handler{}, &handler.OAuthHandlers{}, mw) {
		out[e.Pattern] = describe(e.Handler)
	}
	return out
}

// TestRouteChainsMatchGolden pins every built-in route's middleware, in
// order, and the feature that mounts it. The chain is the route's security
// boundary: a change here must be deliberate and reviewed in the golden's
// diff. Regenerate with go test ./internal/httproutes -run TestRouteChains -update.
func TestRouteChainsMatchGolden(t *testing.T) {
	var b strings.Builder
	section := func(title string, m map[string]string) {
		fmt.Fprintf(&b, "## %s\n\n", title)
		patterns := make([]string, 0, len(m))
		for p := range m {
			patterns = append(patterns, p)
		}
		sort.Strings(patterns)
		for _, p := range patterns {
			fmt.Fprintf(&b, "%s\n    %s\n", p, m[p])
		}
		b.WriteString("\n")
	}
	section("Every feature on", chains(allFeatures, markedMiddleware(true)))

	// Without organization permissions, org operations fall back to the
	// coarse organization roles; without the app operation middleware, app
	// operations fall back to the administrator check.
	noOrgPermissions := allFeatures
	noOrgPermissions.OrgPermissions = false
	noOrgPermissions.OrgPermissionManagement = false
	section("Organization permissions off", chains(noOrgPermissions, markedMiddleware(true)))
	section("No operation middleware", chains(allFeatures, markedMiddleware(false)))

	fmt.Fprintf(&b, "## Routes each feature mounts\n\n")
	all := chains(allFeatures, markedMiddleware(true))
	v := reflect.ValueOf(&allFeatures).Elem()
	for i := range v.NumField() {
		features := allFeatures
		reflect.ValueOf(&features).Elem().Field(i).SetBool(false)
		without := chains(features, markedMiddleware(true))
		var gated []string
		for p := range all {
			if _, ok := without[p]; !ok {
				gated = append(gated, p)
			}
		}
		sort.Strings(gated)
		fmt.Fprintf(&b, "%s\n", v.Type().Field(i).Name)
		for _, p := range gated {
			fmt.Fprintf(&b, "    %s\n", p)
		}
	}

	got := b.String()
	const golden = "testdata/chains.golden"
	if *updateChains {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (regenerate with -update)", err)
	}
	if string(want) != got {
		wantLines, gotLines := strings.Split(string(want), "\n"), strings.Split(got, "\n")
		for i := range max(len(wantLines), len(gotLines)) {
			var w, g string
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if w != g {
				t.Fatalf("route chains differ from %s at line %d:\n got  %q\n want %q\n(if the change is intended, regenerate with -update and review the diff)", golden, i+1, g, w)
			}
		}
	}
}
