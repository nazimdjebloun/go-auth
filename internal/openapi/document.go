// Package openapi builds the OpenAPI 3.1 document of the built-in HTTP routes
// from their descriptions in internal/httproutes, so the document lists
// exactly the routes a configuration mounts, with the wire types the handlers
// decode and encode.
package openapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nazimdjebloun/go-auth/internal/httproutes"
)

// Options are the parts of the document that depend on the configuration.
type Options struct {
	// Version is the go-auth release, reported as info.version.
	Version string
	// ServerURL is the API's public URL, if known.
	ServerURL string
	// Features selects the mounted routes.
	Features httproutes.Features
	// SessionCookie and AdminSessionCookie name the session cookies of the
	// app and admin contexts.
	SessionCookie, AdminSessionCookie string
	// CSRFHeader carries the double-submit token; SessionContextHeader
	// selects the admin context.
	CSRFHeader, SessionContextHeader string
	// ErrorCodes lists every error code a route can return.
	ErrorCodes []string
}

// Document returns the OpenAPI document as indented JSON. Map keys are
// sorted, so equal options give equal bytes.
func Document(opts Options) ([]byte, error) {
	doc, err := build(opts)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	return append(out, '\n'), nil
}

func build(opts Options) (map[string]any, error) {
	s := newSchemas()
	for _, route := range httproutes.AllRoutes() {
		if route.Request != nil && !route.Form {
			s.closed[route.Request] = true
		}
	}
	paths := map[string]any{}
	for _, route := range httproutes.Routes(opts.Features) {
		method, path, _ := strings.Cut(route.Pattern, " ")
		op, err := operation(s, route, path)
		if err != nil {
			return nil, fmt.Errorf("openapi: %s: %w", route.Pattern, err)
		}
		item, _ := paths[path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[path] = item
		}
		item[strings.ToLower(method)] = op
	}

	codes := make([]any, len(opts.ErrorCodes))
	for i, code := range slices.Sorted(slices.Values(opts.ErrorCodes)) {
		codes[i] = code
	}
	s.components["Error"] = map[string]any{
		"type":        "object",
		"description": "Every failure has this body. error is a stable code; message is for people and may change.",
		"properties": map[string]any{
			"error":   map[string]any{"type": "string", "enum": codes},
			"message": map[string]any{"type": "string"},
		},
		"required": []any{"error", "message"},
	}

	doc := map[string]any{
		"openapi":           "3.1.0",
		"jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
		"info": map[string]any{
			"title":   "go-auth",
			"version": opts.Version,
			"license": map[string]any{"name": "MIT", "identifier": "MIT"},
			"description": "The built-in HTTP routes of go-auth for this configuration. " +
				"Sessions travel in cookies. Writes need the Origin header and the CSRF token from " +
				"GET /auth/csrf-token in " + opts.CSRFHeader + ". Send " + opts.SessionContextHeader +
				": admin to use the admin session context.",
		},
		"paths": paths,
		"components": map[string]any{
			"schemas": s.components,
			"responses": map[string]any{
				"Error": map[string]any{
					"description": "The request failed.",
					"content":     map[string]any{"application/json": map[string]any{"schema": refTo("Error")}},
				},
			},
			"parameters": map[string]any{
				"SessionContext": map[string]any{
					"name":        opts.SessionContextHeader,
					"in":          "header",
					"description": "Selects the admin session context and its cookies. Omit it for the app context.",
					"schema":      map[string]any{"type": "string", "enum": []any{"app", "admin"}},
				},
			},
			"securitySchemes": map[string]any{
				"session": map[string]any{
					"type": "apiKey", "in": "cookie", "name": opts.SessionCookie,
					"description": "The app context session cookie.",
				},
				"adminSession": map[string]any{
					"type": "apiKey", "in": "cookie", "name": opts.AdminSessionCookie,
					"description": "The admin context session cookie, used with " + opts.SessionContextHeader + ": admin.",
				},
				"csrfToken": map[string]any{
					"type": "apiKey", "in": "header", "name": opts.CSRFHeader,
					"description": "The token from GET /auth/csrf-token, which also sets its cookie.",
				},
			},
		},
	}
	if opts.ServerURL != "" {
		doc["servers"] = []any{map[string]any{"url": opts.ServerURL}}
	}
	return doc, nil
}

var pathParam = regexp.MustCompile(`\{([A-Za-z]+)\}`)

func operation(s *schemas, route httproutes.Route, path string) (map[string]any, error) {
	op := map[string]any{
		"operationId":   route.Name,
		"summary":       route.Summary,
		"tags":          []any{tag(route.Name)},
		"x-goauth-auth": route.Auth.String(),
	}
	if route.Feature != httproutes.Always {
		op["x-goauth-feature"] = route.Feature.String()
	}
	if p := route.Permission; p.Scope != httproutes.NoScope {
		permission := map[string]any{"scope": p.Scope.String()}
		if p.Key != "" {
			permission["key"] = p.Key
		}
		if p.Scope == httproutes.OrgScope && p.Key != "" {
			permission["fallbackRole"] = p.Fallback.String()
		}
		op["x-goauth-permission"] = permission
	}
	if route.IfMatch {
		op["x-goauth-revision"] = true
	}
	op["security"] = securityOf(route)

	params := []any{map[string]any{"$ref": "#/components/parameters/SessionContext"}}
	for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
		params = append(params, map[string]any{
			"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"},
		})
	}
	if route.IfMatch {
		params = append(params, map[string]any{
			"name": "If-Match", "in": "header", "required": true,
			"description": `The revision the caller last read, quoted, such as "3". A stale revision is a conflict.`,
			"schema":      map[string]any{"type": "string", "pattern": `^"[1-9][0-9]*"$`},
		})
	}
	if route.Query != nil {
		query, err := queryParams(s, route.Query)
		if err != nil {
			return nil, err
		}
		params = append(params, query...)
	}
	op["parameters"] = params

	if route.Request != nil {
		schema, err := s.ref(route.Request)
		if err != nil {
			return nil, err
		}
		mediaType := "application/json"
		if route.Form {
			mediaType = "application/x-www-form-urlencoded"
		}
		op["requestBody"] = map[string]any{
			"required": true,
			"content":  map[string]any{mediaType: map[string]any{"schema": schema}},
		}
	}

	status := route.Status
	if status == 0 {
		status = http.StatusOK
	}
	success := map[string]any{"description": http.StatusText(status)}
	switch {
	case route.Response != nil:
		schema, err := s.ref(route.Response)
		if err != nil {
			return nil, err
		}
		success["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
	case status == http.StatusFound:
		success["description"] = "Redirects the browser to the application's /auth/callback page with the outcome in the query."
		success["headers"] = map[string]any{"Location": map[string]any{"schema": map[string]any{"type": "string"}}}
	}
	responses := map[string]any{
		strconv.Itoa(status): success,
		"default":            map[string]any{"$ref": "#/components/responses/Error"},
	}
	if status == http.StatusFound {
		// A sign-in that sets cookies answers with a page that sets them and
		// then redirects, because some browsers drop cookies on a
		// cross-origin redirect.
		responses["200"] = map[string]any{
			"description": "A page that redirects the browser to /auth/callback after the session cookies are set.",
			"content":     map[string]any{"text/html": map[string]any{"schema": map[string]any{"type": "string"}}},
		}
	}
	op["responses"] = responses
	return op, nil
}

// tag groups an operation by its first name segment, or its first two for
// admin operations: "orgs.members.list" is in orgs, "admin.users.list" in
// admin.users.
func tag(name string) string {
	parts := strings.Split(name, ".")
	if parts[0] == "admin" && len(parts) > 2 {
		return parts[0] + "." + parts[1]
	}
	if len(parts) == 1 {
		return "auth"
	}
	return parts[0]
}

// securityOf lists the credentials a route accepts. Each entry is one way to
// call it; a write needs the CSRF token alongside the session.
func securityOf(route httproutes.Route) []any {
	csrf := route.CSRFChecked()
	with := func(scheme string) map[string]any {
		entry := map[string]any{}
		if scheme != "" {
			entry[scheme] = []any{}
		}
		if csrf {
			entry["csrfToken"] = []any{}
		}
		return entry
	}
	switch route.Auth {
	case httproutes.AuthNone:
		if !csrf {
			return []any{} // public: no credentials at all
		}
		return []any{with("")}
	case httproutes.AuthOptional:
		return []any{with(""), with("session"), with("adminSession")}
	default:
		return []any{with("session"), with("adminSession")}
	}
}

// queryParams lists the parameters of a query type, flattening embedded
// structs as the handler's decoder does.
func queryParams(s *schemas, t reflect.Type) ([]any, error) {
	var params []any
	for i := range t.NumField() {
		field := t.Field(i)
		name, tagged := field.Tag.Lookup("query")
		if !tagged {
			if field.Anonymous && field.Type.Kind() == reflect.Struct {
				nested, err := queryParams(s, field.Type)
				if err != nil {
					return nil, err
				}
				params = append(params, nested...)
			}
			continue
		}
		typ := field.Type
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		schema, err := s.ref(typ)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", name, err)
		}
		if minimum := field.Tag.Get("min"); minimum != "" {
			n, err := strconv.Atoi(minimum)
			if err != nil {
				return nil, fmt.Errorf("query %s: min %q: %w", name, minimum, err)
			}
			schema["minimum"] = n
		}
		if def := field.Tag.Get("default"); def != "" {
			value, err := tagValue(typ, def)
			if err != nil {
				return nil, fmt.Errorf("query %s: default: %w", name, err)
			}
			schema["default"] = value
		}
		param := map[string]any{"name": name, "in": "query", "schema": schema}
		if field.Tag.Get("required") == "true" {
			param["required"] = true
		}
		if typ.Kind() == reflect.Slice {
			// A list is one comma-separated value: eventType=a,b.
			param["style"] = "form"
			param["explode"] = false
		}
		params = append(params, param)
	}
	return params, nil
}

// tagValue converts a struct tag's text to a JSON value of the field's kind.
func tagValue(t reflect.Type, text string) (any, error) {
	switch t.Kind() {
	case reflect.String:
		return text, nil
	case reflect.Bool:
		return strconv.ParseBool(text)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.ParseInt(text, 10, 64)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.ParseUint(text, 10, 64)
	}
	return nil, fmt.Errorf("unsupported kind %s", t.Kind())
}
