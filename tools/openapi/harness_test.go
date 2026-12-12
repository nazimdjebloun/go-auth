package openapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/permission"
	"github.com/nazimdjebloun/go-auth/port"
	_ "modernc.org/sqlite"
)

var update = flag.Bool("update", false, "rewrite testdata/shapes.json from the responses")

// harness is one go-auth instance with every feature on, served through a
// recorder that keeps every response by route pattern.
type harness struct {
	t       *testing.T
	app     *goauthtest.App
	handler http.Handler
	rec     *recorder
}

var appPermissions = goauth.AppPermissionsConfig{
	Enabled:               true,
	EnabledManagementHTTP: true,
	Permissions: []permission.AppPermission{
		permission.App("reports.read", "Read reports", "View the reports page").DefaultFor(permission.AppUser),
		permission.App("billing.manage", "Manage billing", "Change the plan and payment details"),
	},
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return serve(t, goauthtest.New(t, goauthtest.SQLite(t),
		goauth.WithAuthentication(goauth.AuthenticationConfig{EmailPassword: true, OAuth: true}),
		goauth.WithRegistration(goauth.RegistrationConfig{
			EmailPassword:              true,
			OAuth:                      true,
			InviteSignup:               true,
			AllowPublic:                true,
			RequireEmailVerification:   true,
			VerificationResendInterval: -1,
		}),
		goauth.WithProvider(devProvider{}),
		goauth.WithSecurity(goauth.SecurityConfig{AllowEmailChange: true}),
		goauth.WithOrganizations(goauth.OrganizationConfig{Enabled: true}),
		goauth.WithAppPermissions(appPermissions),
		goauth.WithOrgPermissions(goauth.OrgPermissionsConfig{
			Enabled:               true,
			EnabledManagementHTTP: true,
			Permissions: []permission.OrgPermission{
				permission.Org("projects.read", "Read projects", "View projects").DefaultFor(permission.OrgAdmin, permission.OrgMember),
				permission.Org("projects.write", "Write projects", "Create and edit projects").DefaultFor(permission.OrgAdmin),
			},
		}),
		goauth.WithAudit(goauth.AuditConfig{Enabled: true}),
		goauth.WithRateLimit(goauth.RateLimitConfig{Disabled: true}),
	))
}

// serve mounts app's routes behind a recorder.
func serve(t *testing.T, app *goauthtest.App) *harness {
	t.Helper()
	mux := http.NewServeMux()
	if err := app.Auth.Mount(mux); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{mux: mux, next: app.Auth.JSONErrors(mux)}
	return &harness{t: t, app: app, handler: rec, rec: rec}
}

func (h *harness) browser() *goauthtest.Browser {
	return goauthtest.NewBrowser(h.t, h.app.Auth, h.handler)
}

func (h *harness) user(email string) *domain.User {
	return goauthtest.CreateUser(h.t, h.app.Auth, goauthtest.User{Email: email})
}

// code returns the one-time code in the newest message to address.
func (h *harness) code(address string) string {
	h.t.Helper()
	msg := h.app.Mail.Last(h.t, address)
	if c := codeOf(msg.Data); c != "" {
		return c
	}
	h.t.Fatalf("message %q to %s carries no code", msg.Kind(), address)
	return ""
}

// emailChangeCode returns the code mailed to address for one destination of
// an email change, "current" or "new".
func (h *harness) emailChangeCode(address, destination string) string {
	h.t.Helper()
	for _, msg := range slices.Backward(h.app.Mail.To(address)) {
		if d, ok := msg.Data.(port.EmailChangeData); ok && d.Destination == destination {
			return d.Code
		}
	}
	h.t.Fatalf("no %s email-change code to %s", destination, address)
	return ""
}

// linkToken returns the token query parameter of the link in the newest
// message to address.
func (h *harness) linkToken(address string) string {
	h.t.Helper()
	msg := h.app.Mail.Last(h.t, address)
	var link string
	switch d := msg.Data.(type) {
	case port.PasswordResetData:
		link = d.ResetURL
	case port.InviteData:
		link = d.InviteURL
	case port.OrgInviteData:
		link = d.InviteURL
	default:
		h.t.Fatalf("message %q to %s carries no link", msg.Kind(), address)
	}
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("token") == "" {
		h.t.Fatalf("link %q has no token", link)
	}
	return u.Query().Get("token")
}

func codeOf(data port.TemplateData) string {
	v := reflect.ValueOf(data)
	if v.Kind() != reflect.Struct {
		return ""
	}
	if f := v.FieldByName("Code"); f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

// object decodes a JSON object response.
func object(t *testing.T, res *goauthtest.Response) map[string]any {
	t.Helper()
	var m map[string]any
	res.JSON(&m)
	return m
}

// field reads a string at a dotted path, such as "user.id" or "items.0.id".
func field(t *testing.T, v any, path string) string {
	t.Helper()
	cur := v
	for part := range strings.SplitSeq(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			cur = node[part]
		case []any:
			var i int
			if _, err := fmt.Sscan(part, &i); err != nil || i >= len(node) {
				t.Fatalf("field %s: no element %s", path, part)
			}
			cur = node[i]
		default:
			t.Fatalf("field %s: %T has no %s", path, cur, part)
		}
	}
	s, ok := cur.(string)
	if !ok || s == "" {
		t.Fatalf("field %s: %#v is not a non-empty string", path, cur)
	}
	return s
}

// devProvider is a fake OAuth provider named "dev". It trusts the code,
// which is the email address to sign in as, reported verified unless the
// code starts with "unverified:".
type devProvider struct{}

func (devProvider) Name() string { return "dev" }

func (devProvider) AuthURL(state, codeChallenge string) string {
	q := url.Values{"state": {state}, "code_challenge": {codeChallenge}}
	return "https://oauth.test/authorize?" + q.Encode()
}

func (devProvider) Exchange(_ context.Context, code, _ string) (*port.OAuthProfile, error) {
	email, unverified := strings.CutPrefix(strings.ToLower(strings.TrimSpace(code)), "unverified:")
	if !strings.Contains(email, "@") {
		return nil, errors.New("dev provider: code is not an email")
	}
	name, _, _ := strings.Cut(email, "@")
	return &port.OAuthProfile{Provider: "dev", ProviderUserID: "dev:" + email, Email: email, EmailVerified: !unverified, Name: name}, nil
}

// stateOf returns the state parameter of a provider authorization URL.
func stateOf(t *testing.T, authURL string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatalf("authorization URL %q has no state", authURL)
	}
	return u.Query().Get("state")
}

// recorder serves the mux and keeps the shape of every response, keyed by
// the pattern that served it and the status.
type recorder struct {
	mux  *http.ServeMux
	next http.Handler

	mu     sync.Mutex
	shapes map[string]map[string]any // pattern -> status -> shape
	calls  []call
}

// call is one exchange, kept raw for contract validation.
type call struct {
	Pattern     string
	Query       url.Values
	Request     []byte
	RequestType string
	Status      int
	ContentType string
	Body        []byte
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	_, pattern := r.mux.Handler(req)
	var request []byte
	if req.Body != nil {
		var err error
		if request, err = io.ReadAll(req.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(request))
	}
	c := &capture{ResponseWriter: w}
	r.next.ServeHTTP(c, req)
	if c.status == 0 {
		c.status = http.StatusOK
	}
	shape := responseShape(c.status, c.Header(), c.body.Bytes())
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.shapes == nil {
		r.shapes = map[string]map[string]any{}
	}
	if pattern == "" {
		pattern = "(unmatched) " + req.Method + " " + req.URL.Path
	}
	byStatus := r.shapes[pattern]
	if byStatus == nil {
		byStatus = map[string]any{}
		r.shapes[pattern] = byStatus
	}
	status := fmt.Sprint(c.status)
	if old, ok := byStatus[status]; ok {
		shape = merge(old, shape)
	}
	byStatus[status] = shape
	r.calls = append(r.calls, call{
		Pattern:     pattern,
		Query:       req.URL.Query(),
		Request:     request,
		RequestType: req.Header.Get("Content-Type"),
		Status:      c.status,
		ContentType: c.Header().Get("Content-Type"),
		Body:        bytes.Clone(c.body.Bytes()),
	})
}

type capture struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

func (c *capture) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// responseShape describes a response without its values: JSON bodies by
// their structure, redirects by their target, anything else by its media
// type.
func responseShape(status int, header http.Header, body []byte) any {
	if location := header.Get("Location"); status >= 300 && status < 400 {
		return map[string]any{"redirect": redirectShape(location)}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return "empty"
	}
	mediaType, _, _ := strings.Cut(header.Get("Content-Type"), ";")
	if mediaType != "application/json" {
		return "media:" + mediaType
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return "invalid-json"
	}
	return shapeOf(v)
}

// redirectShape keeps a redirect's path and the query parameters that
// select the client's next step, and drops values that change every run.
func redirectShape(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return "invalid-url"
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for key := range q {
		switch key {
		case "step", "error", "provider", "verificationDelivery":
			keys = append(keys, key+"="+q.Get(key))
		default:
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return u.Path + "?" + strings.Join(keys, "&")
}

// shapeOf replaces every JSON value by its kind. Timestamps are told apart
// from other strings because the spec gives them a format.
func shapeOf(v any) any {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case string:
		if _, err := time.Parse(time.RFC3339Nano, x); err == nil {
			return "date-time"
		}
		return "string"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		elem := shapeOf(x[0])
		for _, item := range x[1:] {
			elem = merge(elem, shapeOf(item))
		}
		return []any{elem}
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			out[key] = shapeOf(value)
		}
		return out
	}
	return fmt.Sprintf("unknown:%T", v)
}

// union is the key of a shape that is one of several shapes.
const union = "|"

// merge combines two shapes seen for the same value: objects key by key, a
// key missing from one side as "absent", arrays by element, and anything
// else as a sorted union.
func merge(a, b any) any {
	if reflect.DeepEqual(a, b) {
		return a
	}
	if a == "[]" {
		if _, ok := b.([]any); ok {
			return b
		}
	}
	if b == "[]" {
		if _, ok := a.([]any); ok {
			return a
		}
	}
	if (a == "integer" && b == "number") || (a == "number" && b == "integer") {
		return "number"
	}
	am, aObj := a.(map[string]any)
	bm, bObj := b.(map[string]any)
	if aObj && bObj && am[union] == nil && bm[union] == nil {
		out := make(map[string]any, len(am)+len(bm))
		for key, va := range am {
			vb, ok := bm[key]
			if !ok {
				vb = "absent"
			}
			out[key] = merge(va, vb)
		}
		for key, vb := range bm {
			if _, ok := am[key]; !ok {
				out[key] = merge("absent", vb)
			}
		}
		return out
	}
	aa, aArr := a.([]any)
	ba, bArr := b.([]any)
	if aArr && bArr {
		return []any{merge(aa[0], ba[0])}
	}
	members := map[string]any{}
	for _, side := range []any{a, b} {
		if m, ok := side.(map[string]any); ok && m[union] != nil {
			for _, member := range m[union].([]any) {
				members[canonical(member)] = member
			}
			continue
		}
		members[canonical(side)] = side
	}
	keys := make([]string, 0, len(members))
	for key := range members {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	list := make([]any, 0, len(keys))
	for _, key := range keys {
		list = append(list, members[key])
	}
	return map[string]any{union: list}
}

func canonical(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

const shapesGolden = "testdata/shapes.json"

// checkShapes compares the recorded shapes with the golden, or rewrites it
// with -update.
func (r *recorder) checkShapes(t *testing.T) {
	t.Helper()
	got, err := json.MarshalIndent(r.shapes, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(shapesGolden, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(shapesGolden)
	if err != nil {
		t.Fatalf("%v (run go test ./... -update to create it)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		var wantShapes map[string]map[string]any
		if err := json.Unmarshal(want, &wantShapes); err != nil {
			t.Fatal(err)
		}
		for _, pattern := range sortedKeys(r.shapes, wantShapes) {
			for _, status := range sortedKeys(r.shapes[pattern], wantShapes[pattern]) {
				g, w := r.shapes[pattern][status], wantShapes[pattern][status]
				if canonical(g) != canonical(w) {
					t.Errorf("%s %s:\n got  %s\n want %s", pattern, status, canonical(g), canonical(w))
				}
			}
		}
		t.Errorf("response shapes differ from %s; if the change is intended, run go test ./... -update", shapesGolden)
	}
}

func sortedKeys[V any](maps ...map[string]V) []string {
	seen := map[string]bool{}
	for _, m := range maps {
		for key := range m {
			seen[key] = true
		}
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
