package goauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

type openAPIDoc struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		SecuritySchemes map[string]struct {
			Name string `json:"name"`
		} `json:"securitySchemes"`
	} `json:"components"`
}

func parseOpenAPI(t *testing.T, raw []byte) openAPIDoc {
	t.Helper()
	var doc openAPIDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func (d openAPIDoc) operations() []string {
	var ops []string
	for path, item := range d.Paths {
		for method := range item {
			ops = append(ops, strings.ToUpper(method)+" "+path)
		}
	}
	sort.Strings(ops)
	return ops
}

// The document an Auth serves lists exactly the routes it mounts, and a
// Config describes the same document before New.
func TestOpenAPIListsTheMountedRoutes(t *testing.T) {
	opts := minimalOpts(
		WithBrowser(BrowserConfig{
			AllowedOrigins: []string{"https://example.com"},
			Cookies:        CookieConfig{Name: "app_sid", AdminName: "admin_sid"},
		}),
		WithOrganizations(OrganizationConfig{Enabled: true}),
		// buildAuth adds this too; the Config must match.
		WithRegistration(RegistrationConfig{AllowPublic: true, EmailPassword: true}),
	)
	cfg, err := NewConfig(opts...)
	if err != nil {
		t.Fatal(err)
	}
	fromConfig, err := cfg.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	a := buildAuth(t, opts...)
	fromAuth, err := a.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fromConfig, fromAuth) {
		t.Fatal("Config.OpenAPI and Auth.OpenAPI differ for one configuration")
	}

	doc := parseOpenAPI(t, fromAuth)
	var mounted []string
	for _, route := range a.routes {
		mounted = append(mounted, route.Pattern)
	}
	sort.Strings(mounted)
	if got := doc.operations(); strings.Join(got, "\n") != strings.Join(mounted, "\n") {
		t.Fatalf("documented operations differ from the mounted routes:\n got %v\nwant %v", got, mounted)
	}
	if _, ok := doc.Paths["/auth/orgs"]; !ok {
		t.Fatal("organization routes are mounted but not documented")
	}
	schemes := doc.Components.SecuritySchemes
	if schemes["session"].Name != "app_sid" || schemes["adminSession"].Name != "admin_sid" {
		t.Fatalf("security schemes name %q and %q, want the configured cookies", schemes["session"].Name, schemes["adminSession"].Name)
	}
}

func TestOpenAPIWithoutHTTPRoutes(t *testing.T) {
	cfg, err := NewConfig(minimalOpts(WithTransport(TransportServices))...)
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := cfg.OpenAPI(); !errors.Is(err, ErrNoHTTPRoutes) || doc != nil {
		t.Fatalf("OpenAPI() = %d bytes, %v; want ErrNoHTTPRoutes", len(doc), err)
	}
}

func TestOpenAPIRejectsAnInvalidConfig(t *testing.T) {
	if doc, err := (&Config{}).OpenAPI(); err == nil || doc != nil {
		t.Fatalf("an unvalidated configuration produced a document: %d bytes, %v", len(doc), err)
	}
}

func TestOpenAPIHandlerServesTheDocument(t *testing.T) {
	a := buildAuth(t, minimalOpts()...)
	want, err := a.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	handler, err := a.OpenAPIHandler()
	if err != nil {
		t.Fatal(err)
	}

	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/json" || !bytes.Equal(res.Body.Bytes(), want) {
		t.Fatalf("GET = %d %q with %d bytes; want 200 application/json with the document", res.Code, res.Header().Get("Content-Type"), res.Body.Len())
	}
	etag := res.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}

	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	req.Header.Set("If-None-Match", etag)
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusNotModified || res.Body.Len() != 0 {
		t.Fatalf("a revalidation = %d with %d bytes; want 304 without a body", res.Code, res.Body.Len())
	}
}

func TestOpenAPIHandlerWithoutHTTPRoutes(t *testing.T) {
	a := buildAuth(t, minimalOpts(WithTransport(TransportServices))...)
	if handler, err := a.OpenAPIHandler(); !errors.Is(err, ErrNoHTTPRoutes) || handler != nil {
		t.Fatalf("OpenAPIHandler() = %v, %v; want ErrNoHTTPRoutes", handler, err)
	}
}
