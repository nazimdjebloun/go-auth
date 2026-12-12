package openapi

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/goauthtest"
	"github.com/nazimdjebloun/go-auth/routes"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// specURL names the document inside the schema compiler; nothing is fetched.
const specURL = "https://go-auth.test/openapi.json"

// contract checks recorded exchanges against the OpenAPI document of an Auth.
type contract struct {
	doc      any
	compiler *jsonschema.Compiler
	schemas  map[string]*jsonschema.Schema // JSON pointer -> compiled schema
}

func newContract(t *testing.T, auth *goauth.Auth) *contract {
	t.Helper()
	raw, err := auth.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.AssertFormat()
	if err := compiler.AddResource(specURL, doc); err != nil {
		t.Fatal(err)
	}
	return &contract{doc: doc, compiler: compiler, schemas: map[string]*jsonschema.Schema{}}
}

// TestDefaultConfigContract checks the document of the default
// configuration, which leaves out every optional feature, against the
// requests of an ordinary session.
func TestDefaultConfigContract(t *testing.T) {
	h := serve(t, goauthtest.New(t, goauthtest.SQLite(t)))
	h.user("plain@example.com")
	b := h.browser()
	do(b, routes.Login, nil, map[string]any{"email": "plain@example.com", "password": password}, http.StatusOK)
	do(b, routes.Me, nil, nil, http.StatusOK)
	do(b, routes.ListSessions, nil, nil, http.StatusOK)
	do(b, routes.Login, nil, map[string]any{"email": "plain@example.com", "password": "wrong-password"}, http.StatusUnauthorized)
	do(b, routes.Logout, nil, nil, http.StatusOK)
	do(b, routes.Me, nil, nil, http.StatusUnauthorized)
	h.checkContract()
}

// checkContract fails for every recorded exchange that the OpenAPI document
// does not describe.
func (h *harness) checkContract() {
	h.t.Helper()
	c := newContract(h.t, h.app.Auth)
	for _, call := range h.rec.calls {
		if strings.HasPrefix(call.Pattern, "(unmatched)") {
			continue // checkCoverage reports these
		}
		for _, err := range c.check(call) {
			h.t.Errorf("%s answered %d: %v", call.Pattern, call.Status, err)
		}
	}
}

// check returns every way call departs from its operation in the document.
// Requests are checked only when they succeeded: failing requests are
// often wrong on purpose.
func (c *contract) check(call call) []error {
	method, path, _ := strings.Cut(call.Pattern, " ")
	opPtr := "/paths/" + escape(path) + "/" + strings.ToLower(method)
	op, ok := c.lookup(opPtr).(map[string]any)
	if !ok {
		return []error{errors.New("the document has no such operation")}
	}
	var errs []error
	if call.Status < http.StatusBadRequest {
		errs = append(errs, c.checkQuery(op, call)...)
		if err := c.checkRequest(op, opPtr, call); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.checkResponse(op, opPtr, call); err != nil {
		errs = append(errs, err)
	}
	return errs
}

func (c *contract) checkQuery(op map[string]any, call call) []error {
	params := map[string]bool{} // name -> required
	for _, p := range op["parameters"].([]any) {
		param, _ := c.resolve(p, "")
		if param["in"] == "query" {
			params[param["name"].(string)] = param["required"] == true
		}
	}
	var errs []error
	for name := range call.Query {
		if _, ok := params[name]; !ok {
			errs = append(errs, fmt.Errorf("query parameter %q is not documented", name))
		}
	}
	for name, required := range params {
		if required && !call.Query.Has(name) {
			errs = append(errs, fmt.Errorf("required query parameter %q was accepted without a value", name))
		}
	}
	return errs
}

func (c *contract) checkRequest(op map[string]any, opPtr string, call call) error {
	body, documented := op["requestBody"]
	if !documented {
		if len(bytes.TrimSpace(call.Request)) > 0 {
			return fmt.Errorf("request body %s is not documented", call.Request)
		}
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(call.RequestType)
	if err != nil {
		return fmt.Errorf("request content type %q: %w", call.RequestType, err)
	}
	content := body.(map[string]any)["content"].(map[string]any)
	if _, ok := content[mediaType]; !ok {
		return fmt.Errorf("request content type %s is not one of %v", mediaType, slices.Sorted(maps.Keys(content)))
	}
	ptr := opPtr + "/requestBody/content/" + escape(mediaType) + "/schema"
	if mediaType != "application/x-www-form-urlencoded" {
		return c.validate(ptr, call.Request, "request")
	}
	form, err := url.ParseQuery(string(call.Request))
	if err != nil {
		return fmt.Errorf("request form %q: %w", call.Request, err)
	}
	fields := map[string]any{}
	for name := range form {
		fields[name] = form.Get(name)
	}
	return c.validateValue(ptr, fields, call.Request, "request")
}

func (c *contract) checkResponse(op map[string]any, opPtr string, call call) error {
	responses := op["responses"].(map[string]any)
	key := strconv.Itoa(call.Status)
	if _, ok := responses[key]; !ok {
		if call.Status < http.StatusBadRequest {
			return errors.New("the status is not documented")
		}
		key = "default"
	}
	response, ptr := c.resolve(responses[key], opPtr+"/responses/"+key)
	content, _ := response["content"].(map[string]any)
	if len(content) == 0 {
		if call.Status >= 300 && call.Status < 400 {
			return nil // http.Redirect may add a short HTML note
		}
		if len(bytes.TrimSpace(call.Body)) > 0 {
			return fmt.Errorf("response body %s is not documented", call.Body)
		}
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(call.ContentType)
	if err != nil {
		return fmt.Errorf("content type %q: %w", call.ContentType, err)
	}
	if _, ok := content[mediaType]; !ok {
		return fmt.Errorf("content type %s is not one of %v", mediaType, slices.Sorted(maps.Keys(content)))
	}
	if mediaType != "application/json" {
		return nil
	}
	return c.validate(ptr+"/content/application~1json/schema", call.Body, "response")
}

// validate checks a JSON body against the schema at a pointer into the
// document.
func (c *contract) validate(ptr string, body []byte, what string) error {
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s body %q is not JSON: %w", what, body, err)
	}
	return c.validateValue(ptr, value, body, what)
}

// validateValue checks a decoded body against the schema at a pointer into
// the document.
func (c *contract) validateValue(ptr string, value any, body []byte, what string) error {
	schema, ok := c.schemas[ptr]
	if !ok {
		var err error
		if schema, err = c.compiler.Compile(specURL + "#" + ptr); err != nil {
			return fmt.Errorf("compile %s: %w", ptr, err)
		}
		c.schemas[ptr] = schema
	}
	if err := schema.Validate(value); err != nil {
		return fmt.Errorf("%s body %s:\n%w", what, body, err)
	}
	return nil
}

// resolve follows a local $ref and returns the object and its pointer.
func (c *contract) resolve(v any, ptr string) (map[string]any, string) {
	m, _ := v.(map[string]any)
	if ref, ok := m["$ref"].(string); ok {
		ptr = strings.TrimPrefix(ref, "#")
		m, _ = c.lookup(ptr).(map[string]any)
	}
	return m, ptr
}

// lookup returns the value at a JSON pointer into the document, or nil.
func (c *contract) lookup(ptr string) any {
	cur := c.doc
	for token := range strings.SplitSeq(strings.TrimPrefix(ptr, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[strings.NewReplacer("~1", "/", "~0", "~").Replace(token)]
	}
	return cur
}

// escape encodes a path as one JSON pointer token.
func escape(token string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(token)
}
