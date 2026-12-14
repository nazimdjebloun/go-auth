package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// types writes every component schema as a TypeScript type: objects as
// interfaces (a property is optional unless the schema requires it), string
// enums as unions. The arrays of a request body are readonly, so a caller
// can pass a readonly array.
func (g *generator) types() string {
	names := sortedKeys(g.doc.Components.Schemas)
	sent := g.requestBodies()
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("// The JSON shapes of go-auth's routes: every schema in the OpenAPI\n")
	b.WriteString("// document's components. Optional properties are left out of the JSON when\n")
	b.WriteString("// empty.\n")
	for _, name := range names {
		s := g.doc.Components.Schemas[name]
		b.WriteString("\n")
		writeDoc(&b, "", s.Description)
		if isObject(s) && len(s.Properties) > 0 {
			fmt.Fprintf(&b, "export interface %s {\n", tsName(name))
			g.writeProperties(&b, name, s, "  ", sent[name])
			b.WriteString("}\n")
			continue
		}
		fmt.Fprintf(&b, "export type %s = %s;\n", tsName(name), g.tsType(s, name, sent[name]))
	}
	return b.String()
}

// requestBodies names the component schemas some operation sends as its body.
func (g *generator) requestBodies() map[string]bool {
	out := map[string]bool{}
	for _, op := range g.doc.operations() {
		if op.RequestBody == nil {
			continue
		}
		if s := op.RequestBody.Content["application/json"].Schema; s != nil && s.Ref != "" {
			out[strings.TrimPrefix(s.Ref, "#/components/schemas/")] = true
		}
	}
	return out
}

// writeProperties writes an object schema's properties, one per line. An
// optional property also takes `undefined`, as the client's own inputs do
// under exactOptionalPropertyTypes.
func (g *generator) writeProperties(b *strings.Builder, owner string, s *schema, indent string, sent bool) {
	for _, prop := range sortedKeys(s.Properties) {
		p := s.Properties[prop]
		writeDoc(b, indent, p.Description)
		ts := g.tsType(p, owner+"."+prop, sent)
		opt := ""
		if !s.requires(prop) {
			opt = "?"
			ts = union([]string{ts, "undefined"})
		}
		fmt.Fprintf(b, "%s%s%s: %s;\n", indent, propName(prop), opt, ts)
	}
}

func isObject(s *schema) bool {
	return len(s.Type) == 1 && s.Type[0] == "object"
}

// tsType converts a schema. owner names it in warnings; sent makes its
// arrays readonly (the schema is a request's, not a response's).
func (g *generator) tsType(s *schema, owner string, sent bool) string {
	if s == nil {
		return "unknown"
	}
	if s.Ref != "" {
		return refName(s.Ref)
	}
	if len(s.AllOf) > 0 || len(s.OneOf) > 0 {
		g.warn(fmt.Sprintf("%s: allOf and oneOf are not supported; typed as unknown", owner))
		return "unknown"
	}
	if len(s.AnyOf) > 0 {
		parts := make([]string, 0, len(s.AnyOf))
		for _, alt := range s.AnyOf {
			parts = append(parts, g.tsType(alt, owner, sent))
		}
		return union(parts)
	}
	if len(s.Enum) > 0 {
		parts := make([]string, 0, len(s.Enum))
		for _, v := range s.Enum {
			parts = append(parts, strconv.Quote(v))
		}
		return union(parts)
	}
	if len(s.Type) == 0 {
		return "unknown"
	}
	parts := make([]string, 0, len(s.Type))
	for _, t := range s.Type {
		parts = append(parts, g.primitive(t, s, owner, sent))
	}
	return union(parts)
}

func (g *generator) primitive(t string, s *schema, owner string, sent bool) string {
	switch t {
	case "string":
		return "string"
	case "integer", "number":
		return "number"
	case "boolean":
		return "boolean"
	case "null":
		return "null"
	case "array":
		inner := g.tsType(s.Items, owner+"[]", sent)
		if strings.ContainsAny(inner, " |") {
			inner = "(" + inner + ")"
		}
		if sent {
			return "readonly " + inner + "[]"
		}
		return inner + "[]"
	case "object":
		if len(s.Properties) > 0 {
			var b strings.Builder
			b.WriteString("{\n")
			g.writeProperties(&b, owner, s, "  ", sent)
			b.WriteString("}")
			return b.String()
		}
		return "Record<string, " + g.additional(s, owner, sent) + ">"
	}
	g.warn(fmt.Sprintf("%s: unknown schema type %q typed as unknown", owner, t))
	return "unknown"
}

// additional types the values of an object without properties.
func (g *generator) additional(s *schema, owner string, sent bool) string {
	raw := strings.TrimSpace(string(s.AdditionalProperties))
	if raw == "" || raw == "true" {
		return "unknown"
	}
	var inner schema
	if err := json.Unmarshal(s.AdditionalProperties, &inner); err != nil {
		g.warn(fmt.Sprintf("%s: additionalProperties %s typed as unknown", owner, raw))
		return "unknown"
	}
	return g.tsType(&inner, owner+"{}", sent)
}

func union(parts []string) string {
	seen := map[string]bool{}
	out := parts[:0:0]
	for _, p := range parts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return strings.Join(out, " | ")
}

// propName quotes a property name that is not a valid identifier.
func propName(name string) string {
	for i, r := range name {
		ok := r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return strconv.Quote(name)
		}
	}
	return name
}

// writeDoc writes text as a JSDoc comment, nothing when it is empty.
func writeDoc(b *strings.Builder, indent, text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	lines := strings.Split(text, "\n")
	if len(lines) == 1 {
		fmt.Fprintf(b, "%s/** %s */\n", indent, escapeDoc(lines[0]))
		return
	}
	fmt.Fprintf(b, "%s/**\n", indent)
	for _, l := range lines {
		l = strings.TrimRight(escapeDoc(l), " ")
		if l == "" {
			fmt.Fprintf(b, "%s *\n", indent)
			continue
		}
		fmt.Fprintf(b, "%s * %s\n", indent, l)
	}
	fmt.Fprintf(b, "%s */\n", indent)
}

func escapeDoc(s string) string { return strings.ReplaceAll(s, "*/", "*\\/") }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
