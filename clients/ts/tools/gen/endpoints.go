package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// internalOperations are the routes the SDK never calls, with the reason.
var internalOperations = map[string]string{
	"csrf.token":         "the transport fetches and renews the CSRF token itself",
	"oauth.callback":     "the provider redirects the browser there",
	"oauth.callbackPost": "the provider posts the browser there",
}

// features maps the document's x-goauth-feature values to the SDK's Feature
// names, in the order the SDK lists them.
var features = []struct{ spec, sdk string }{
	{"emailRegistration", "registration"},
	{"inviteSignup", "invites"},
	{"oauth", "oauth"},
	{"organizations", "organizations"},
	{"emailChange", "emailChange"},
	{"appPermissions", "appPermissions"},
	{"appPermissionManagement", "appPermissionManagement"},
	{"orgPermissions", "orgPermissions"},
	{"orgPermissionManagement", "orgPermissionManagement"},
}

func sdkFeature(spec string) string {
	for _, f := range features {
		if f.spec == spec {
			return f.sdk
		}
	}
	must(fmt.Errorf("x-goauth-feature %q has no SDK feature; add it to features in tools/gen", spec))
	return ""
}

// endpoint is one operation as the SDK calls it.
type endpoint struct {
	op     *operation
	name   string
	path   string // with {inputKey} placeholders
	params []field
	query  []field
	body   string // the request schema's component name, "" for none
	keys   []string
	result string
	list   string
	inline []field // body properties of an inline request schema
}

type field struct {
	name, ts, doc string
	required      bool
}

var placeholder = regexp.MustCompile(`\{([^}]+)\}`)

// inputKey is the SDK name of a path wildcard: orgID becomes orgId.
func inputKey(wildcard string) string {
	if base, ok := strings.CutSuffix(wildcard, "ID"); ok {
		return base + "Id"
	}
	return wildcard
}

func (g *generator) endpoints() []*endpoint {
	var out []*endpoint
	seen := map[string]bool{}
	for _, op := range g.doc.operations() {
		if seen[op.OperationID] {
			must(fmt.Errorf("operationId %s is used twice", op.OperationID))
		}
		seen[op.OperationID] = true
		if _, skip := internalOperations[op.OperationID]; skip {
			continue
		}
		out = append(out, g.endpoint(op))
	}
	for name := range internalOperations {
		if !seen[name] {
			must(fmt.Errorf("internal operation %s is not in the document; update internalOperations", name))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (g *generator) endpoint(op *operation) *endpoint {
	e := &endpoint{op: op, name: op.OperationID}
	taken := map[string]string{}
	claim := func(key, from string) {
		if prev, dup := taken[key]; dup {
			must(fmt.Errorf("%s: input key %q is both a %s and a %s", e.name, key, prev, from))
		}
		taken[key] = from
		e.keys = append(e.keys, key)
	}
	e.path = placeholder.ReplaceAllStringFunc(op.path, func(m string) string {
		return "{" + inputKey(m[1:len(m)-1]) + "}"
	})
	for _, p := range op.Parameters {
		switch p.In {
		case "path":
			key := inputKey(p.Name)
			claim(key, "path parameter")
			e.params = append(e.params, field{name: key, ts: "string", required: true, doc: p.Description})
		case "query":
			claim(p.Name, "query parameter")
			e.query = append(e.query, field{name: p.Name, ts: g.tsType(p.Schema, e.name+"?"+p.Name, true), required: p.Required, doc: p.Description})
		case "header":
			// X-GoAuth-Session and If-Match: the transport sends them.
		default:
			g.warn(fmt.Sprintf("%s: %s parameter %s ignored", e.name, p.In, p.Name))
		}
	}
	if op.Revision {
		claim("revision", "revision")
	}
	if rb := op.RequestBody; rb != nil {
		media, ok := rb.Content["application/json"]
		if !ok || media.Schema == nil {
			must(fmt.Errorf("%s: the SDK sends JSON bodies only", e.name))
		}
		body := g.doc.resolve(media.Schema)
		if media.Schema.Ref != "" {
			e.body = refName(media.Schema.Ref)
		} else {
			for _, prop := range sortedKeys(body.Properties) {
				e.inline = append(e.inline, field{name: prop, ts: g.tsType(body.Properties[prop], e.name+"."+prop, true), required: body.requires(prop)})
			}
		}
		for _, prop := range sortedKeys(body.Properties) {
			claim(prop, "body field")
		}
	}
	e.result = g.result(e)
	return e
}

// result types the success response and finds the list a GET returns.
func (g *generator) result(e *endpoint) string {
	for _, status := range []string{"200", "201", "204"} {
		res, ok := e.op.Responses[status]
		if !ok {
			continue
		}
		if status == "204" || len(res.Content) == 0 {
			return "void"
		}
		media, ok := res.Content["application/json"]
		if !ok {
			must(fmt.Errorf("%s: a %s response that is not JSON", e.name, status))
		}
		if e.op.method == "GET" {
			if s := g.doc.resolve(media.Schema); s != nil {
				var arrays []string
				for _, prop := range sortedKeys(s.Properties) {
					if t := s.Properties[prop].Type; len(t) == 1 && t[0] == "array" {
						arrays = append(arrays, prop)
					}
				}
				if len(arrays) == 1 {
					e.list = arrays[0]
				}
			}
		}
		return g.tsType(media.Schema, e.name, false)
	}
	must(fmt.Errorf("%s: no 200, 201 or 204 response", e.name))
	return ""
}

// typeName is the PascalCase name of an operation: orgs.members.list is OrgsMembersList.
func typeName(operationID string) string {
	var b strings.Builder
	for _, part := range strings.Split(operationID, ".") {
		r := []rune(part)
		r[0] = unicode.ToUpper(r[0])
		b.WriteString(string(r))
	}
	return b.String()
}

// inputType names the input of e, or "void" when it takes none.
func (e *endpoint) inputType() string {
	if len(e.keys) == 0 {
		return "void"
	}
	return typeName(e.name) + "Input"
}

func (e *endpoint) feature() string {
	if e.op.Feature == "" {
		return ""
	}
	return sdkFeature(e.op.Feature)
}

// endpointsFile writes generated/endpoints.ts: the input types, and every
// endpoint in a tree keyed by the dotted operationId.
func (g *generator) endpointsFile(eps []*endpoint) string {
	var b strings.Builder
	b.WriteString(header)
	imports := map[string]bool{}
	for _, e := range eps {
		collectRefs(e.result, imports)
		if e.body != "" {
			imports[e.body] = true
		}
		for _, f := range append(append(append([]field{}, e.params...), e.query...), e.inline...) {
			collectRefs(f.ts, imports)
		}
	}
	b.WriteString("import type { Endpoint } from \"../endpoints/endpoint.js\";\n")
	if len(imports) > 0 {
		b.WriteString("import type {\n")
		for _, name := range sortedKeys(imports) {
			fmt.Fprintf(&b, "  %s,\n", name)
		}
		b.WriteString("} from \"./types.js\";\n")
	}

	b.WriteString("\n/** The optional features of go-auth: each one mounts routes that are otherwise absent. */\n")
	b.WriteString("export const FEATURES = [\n")
	for _, f := range features {
		fmt.Fprintf(&b, "  %q,\n", f.sdk)
	}
	b.WriteString("] as const;\n")

	for _, e := range eps {
		if t := e.inputType(); t != "void" {
			b.WriteString("\n")
			g.writeInput(&b, e, t)
		}
	}

	b.WriteString("\n/**\n * Every go-auth route the SDK calls, by its OpenAPI operationId: `orgs.members.list`\n")
	b.WriteString(" * is `endpoints.orgs.members.list`. The client binds this tree; behavior the\n")
	b.WriteString(" * routes need beyond sending a request lives in `endpoints/behavior.ts`.\n */\n")
	b.WriteString("export const endpoints = ")
	g.writeTree(&b, buildTree(eps), "")
	b.WriteString(";\n")
	return b.String()
}

var identifier = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)

// collectRefs records every capitalized identifier of a type expression:
// the component names it uses.
func collectRefs(ts string, into map[string]bool) {
	for _, id := range identifier.FindAllString(ts, -1) {
		if id != "Record" && unicode.IsUpper(rune(id[0])) {
			into[id] = true
		}
	}
}

func (g *generator) writeInput(b *strings.Builder, e *endpoint, name string) {
	fmt.Fprintf(b, "/** What `%s` sends: %s. */\n", e.name, e.inputSummary())
	own := append(append([]field{}, e.params...), e.query...)
	own = append(own, e.inline...)
	if e.op.Revision {
		own = append(own, field{
			name:     "revision",
			ts:       "number",
			required: true,
			doc:      "The revision you last read, sent as `If-Match`. go-auth refuses the write with `revision_mismatch` when it has changed since.",
		})
	}
	if e.body != "" && len(own) == 0 {
		fmt.Fprintf(b, "export type %s = %s;\n", name, e.body)
		return
	}
	fmt.Fprintf(b, "export interface %s", name)
	if e.body != "" {
		fmt.Fprintf(b, " extends %s", e.body)
	}
	b.WriteString(" {\n")
	for _, f := range own {
		writeDoc(b, "  ", f.doc)
		opt := "?"
		ts := f.ts
		if f.required {
			opt = ""
		} else {
			ts += " | undefined"
		}
		fmt.Fprintf(b, "  %s%s: %s;\n", f.name, opt, ts)
	}
	b.WriteString("}\n")
}

func (e *endpoint) inputSummary() string {
	var parts []string
	if len(e.params) > 0 {
		parts = append(parts, "the path parameters")
	}
	if len(e.query) > 0 {
		parts = append(parts, "the query")
	}
	if e.op.Revision {
		parts = append(parts, "the revision")
	}
	if e.body != "" || len(e.inline) > 0 {
		parts = append(parts, "the JSON body")
	}
	switch len(parts) {
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

type tree struct {
	leaf     *endpoint
	children map[string]*tree
}

func buildTree(eps []*endpoint) *tree {
	root := &tree{children: map[string]*tree{}}
	for _, e := range eps {
		node := root
		parts := strings.Split(e.name, ".")
		for i, part := range parts {
			if node.leaf != nil {
				must(fmt.Errorf("%s: %s is an endpoint, not a group", e.name, strings.Join(parts[:i], ".")))
			}
			next, ok := node.children[part]
			if !ok {
				next = &tree{children: map[string]*tree{}}
				node.children[part] = next
			}
			node = next
		}
		if len(node.children) > 0 || node.leaf != nil {
			must(fmt.Errorf("%s is both an endpoint and a group", e.name))
		}
		node.leaf = e
	}
	return root
}

func (g *generator) writeTree(b *strings.Builder, t *tree, indent string) {
	b.WriteString("{\n")
	inner := indent + "  "
	for _, key := range sortedKeys(t.children) {
		child := t.children[key]
		if child.leaf != nil {
			g.writeLeaf(b, child.leaf, key, inner)
			continue
		}
		fmt.Fprintf(b, "%s%s: ", inner, key)
		g.writeTree(b, child, inner)
		b.WriteString(",\n")
	}
	b.WriteString(indent + "}")
}

func (g *generator) writeLeaf(b *strings.Builder, e *endpoint, key, indent string) {
	writeDoc(b, indent, g.leafDoc(e))
	in := indent + "  "
	fmt.Fprintf(b, "%s%s: {\n", indent, key)
	fmt.Fprintf(b, "%sname: %q,\n", in, e.name)
	fmt.Fprintf(b, "%smethod: %q,\n", in, e.op.method)
	fmt.Fprintf(b, "%spath: %q,\n", in, e.path)
	fmt.Fprintf(b, "%sauth: %q,\n", in, e.op.Auth)
	if f := e.feature(); f != "" {
		fmt.Fprintf(b, "%sfeature: %q,\n", in, f)
	} else {
		fmt.Fprintf(b, "%sfeature: undefined,\n", in)
	}
	if p := e.op.Permission; p != nil {
		key := "null"
		if p.Key != "" {
			key = strconv.Quote(p.Key)
		}
		fallback := ""
		if p.FallbackRole != "" {
			fallback = fmt.Sprintf(", fallbackRole: %q", p.FallbackRole)
		}
		fmt.Fprintf(b, "%spermission: { scope: %q, key: %s%s },\n", in, p.Scope, key, fallback)
	} else {
		fmt.Fprintf(b, "%spermission: undefined,\n", in)
	}
	fmt.Fprintf(b, "%squery: %s,\n", in, stringList(fieldNames(e.query)))
	var body []string
	if e.body != "" || len(e.inline) > 0 {
		s := g.doc.resolve(e.op.RequestBody.Content["application/json"].Schema)
		body = sortedKeys(s.Properties)
	}
	if e.op.RequestBody != nil {
		fmt.Fprintf(b, "%sbody: %s,\n", in, stringList(body))
	} else {
		fmt.Fprintf(b, "%sbody: undefined,\n", in)
	}
	fmt.Fprintf(b, "%srevision: %t,\n", in, e.op.Revision)
	if e.list != "" {
		fmt.Fprintf(b, "%slist: %q,\n", in, e.list)
	} else {
		fmt.Fprintf(b, "%slist: undefined,\n", in)
	}
	feature := "undefined"
	if f := e.feature(); f != "" {
		feature = strconv.Quote(f)
	}
	fmt.Fprintf(b, "%s} as Endpoint<%q, %q, %s, %s, %s>,\n", indent, e.name, e.op.method, e.inputType(), e.result, feature)
}

func fieldNames(fields []field) []string {
	if len(fields) == 0 {
		return nil
	}
	names := make([]string, 0, len(fields))
	for _, f := range fields {
		names = append(names, f.name)
	}
	return names
}

func stringList(items []string) string {
	if items == nil {
		return "undefined"
	}
	quoted := make([]string, 0, len(items))
	for _, s := range items {
		quoted = append(quoted, strconv.Quote(s))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// leafDoc is the JSDoc of an endpoint: the summary, the route and what it
// requires, then the hand-written notes from endpoints/docs.md.
func (g *generator) leafDoc(e *endpoint) string {
	var parts []string
	if s := strings.TrimSpace(e.op.Summary); s != "" {
		parts = append(parts, s+".")
	}
	if d := strings.TrimSpace(e.op.Description); d != "" {
		parts = append(parts, d)
	}
	route := fmt.Sprintf("`%s %s`", e.op.method, e.path)
	if f := e.feature(); f != "" {
		route += fmt.Sprintf(". Needs the `%s` feature", f)
	}
	if p := e.op.Permission; p != nil {
		switch {
		case p.Key == "" && p.Scope == "org":
			route += ". Needs membership in the organization"
		case p.Key == "":
			route += ". Needs the full-access app role"
		case p.Scope == "org":
			route += fmt.Sprintf(". Needs `%s` in the organization", p.Key)
		default:
			route += fmt.Sprintf(". Needs `%s`", p.Key)
		}
	}
	parts = append(parts, route+".")
	// Last: a note may end in a tag such as @throws, which runs to the end.
	if d := g.notes[e.name]; d != "" {
		parts = append(parts, d)
	}
	return strings.Join(parts, "\n\n")
}

// readNotes reads endpoints/docs.md: a "## operationId" heading, then the
// text added to that endpoint's JSDoc.
func readNotes(path string, eps []*endpoint) map[string]string {
	notes := map[string]string{}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the generator's own docs.md
	if os.IsNotExist(err) {
		return notes
	}
	must(err)
	known := map[string]bool{}
	for _, e := range eps {
		known[e.name] = true
	}
	var name string
	var text []string
	flush := func() {
		if name == "" {
			return
		}
		if !known[name] {
			must(fmt.Errorf("%s: %q is not an endpoint the SDK calls", path, name))
		}
		if _, dup := notes[name]; dup {
			must(fmt.Errorf("%s: %q has two sections", path, name))
		}
		notes[name] = strings.TrimSpace(strings.Join(text, "\n"))
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			flush()
			name, text = strings.TrimSpace(heading), nil
			continue
		}
		if name != "" {
			text = append(text, line)
		}
	}
	flush()
	return notes
}
