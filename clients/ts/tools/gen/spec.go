package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// The parts of go-auth's OpenAPI 3.1 document the generator reads. The
// document is produced by go-auth's internal/openapi from the route table and
// the httpapi types, so it describes every route exactly as it is mounted.

type document struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas    map[string]*schema    `json:"schemas"`
		Parameters map[string]*parameter `json:"parameters"`
	} `json:"components"`
}

type operation struct {
	OperationID string                   `json:"operationId"`
	Summary     string                   `json:"summary"`
	Description string                   `json:"description"`
	Parameters  []*parameter             `json:"parameters"`
	RequestBody *requestBody             `json:"requestBody"`
	Responses   map[string]*responseSpec `json:"responses"`
	Auth        string                   `json:"x-goauth-auth"`
	Feature     string                   `json:"x-goauth-feature"`
	Permission  *permission              `json:"x-goauth-permission"`
	Revision    bool                     `json:"x-goauth-revision"`

	// Set by the reader.
	method string
	path   string
}

type permission struct {
	Scope        string `json:"scope"`
	Key          string `json:"key"`
	FallbackRole string `json:"fallbackRole"`
}

type parameter struct {
	Ref         string  `json:"$ref"`
	In          string  `json:"in"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Required    bool    `json:"required"`
	Schema      *schema `json:"schema"`
}

type requestBody struct {
	Required bool                 `json:"required"`
	Content  map[string]mediaType `json:"content"`
}

type responseSpec struct {
	Ref     string               `json:"$ref"`
	Content map[string]mediaType `json:"content"`
}

type mediaType struct {
	Schema *schema `json:"schema"`
}

type schema struct {
	Ref                  string             `json:"$ref"`
	Type                 schemaType         `json:"type"`
	Format               string             `json:"format"`
	Description          string             `json:"description"`
	Enum                 []string           `json:"enum"`
	Items                *schema            `json:"items"`
	Properties           map[string]*schema `json:"properties"`
	Required             []string           `json:"required"`
	AdditionalProperties json.RawMessage    `json:"additionalProperties"`
	AnyOf                []*schema          `json:"anyOf"`
	OneOf                []*schema          `json:"oneOf"`
	AllOf                []*schema          `json:"allOf"`
}

// schemaType is the JSON Schema "type": one name or a list of them.
type schemaType []string

func (t *schemaType) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*t = schemaType{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("schema type: %w", err)
	}
	*t = many
	return nil
}

func (s *schema) requires(name string) bool {
	for _, r := range s.Required {
		if r == name {
			return true
		}
	}
	return false
}

func readDocument(path string) *document {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path comes from the -spec flag
	must(err)
	var doc document
	must(json.Unmarshal(data, &doc))
	if doc.Info.Version == "" || len(doc.Paths) == 0 || len(doc.Components.Schemas) == 0 {
		must(fmt.Errorf("%s: not a go-auth OpenAPI document", path))
	}
	return &doc
}

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// operations returns every operation of the document with its method and path.
func (d *document) operations() []*operation {
	var ops []*operation
	for path, item := range d.Paths {
		for _, method := range httpMethods {
			raw, ok := item[method]
			if !ok {
				continue
			}
			var op operation
			must(json.Unmarshal(raw, &op))
			op.method = strings.ToUpper(method)
			op.path = path
			if op.OperationID == "" {
				must(fmt.Errorf("%s %s: no operationId", op.method, path))
			}
			for i, p := range op.Parameters {
				if p.Ref != "" {
					op.Parameters[i] = d.parameter(p.Ref)
				}
			}
			ops = append(ops, &op)
		}
	}
	return ops
}

const (
	schemaRef    = "#/components/schemas/"
	parameterRef = "#/components/parameters/"
)

func (d *document) parameter(ref string) *parameter {
	name, ok := strings.CutPrefix(ref, parameterRef)
	p := d.Components.Parameters[name]
	if !ok || p == nil {
		must(fmt.Errorf("unresolved parameter %s", ref))
	}
	return p
}

// renamed holds the TypeScript names of components whose own name would
// shadow a global: a module that declared Error could not throw one.
var renamed = map[string]string{"Error": "ErrorResponse"}

// refName returns the TypeScript name of a schema reference.
func refName(ref string) string {
	name, ok := strings.CutPrefix(ref, schemaRef)
	if !ok {
		must(fmt.Errorf("unsupported reference %s", ref))
	}
	return tsName(name)
}

// tsName is the TypeScript name of a component.
func tsName(component string) string {
	if to, ok := renamed[component]; ok {
		return to
	}
	return component
}

// resolve follows a schema reference to its component.
func (d *document) resolve(s *schema) *schema {
	for s != nil && s.Ref != "" {
		name, _ := strings.CutPrefix(s.Ref, schemaRef)
		next := d.Components.Schemas[name]
		if next == nil {
			must(fmt.Errorf("unresolved schema %s", s.Ref))
		}
		s = next
	}
	return s
}
