package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// enum is a string type that lists its values, as handler query decoding
// validates them.
type enum interface{ Enum() []string }

var (
	timeType = reflect.TypeFor[time.Time]()
	rawType  = reflect.TypeFor[json.RawMessage]()
	enumType = reflect.TypeFor[enum]()
	anyType  = reflect.TypeFor[any]()

	errUnsupported = errors.New("openapi: unsupported type")
)

// schemas turns Go types into JSON Schema 2020-12, the dialect of OpenAPI
// 3.1, the way encoding/json writes and reads them. Each named struct and
// enum type becomes one entry under components/schemas, referenced by name;
// other types are inlined.
type schemas struct {
	components map[string]any
	names      map[reflect.Type]string
	// closed lists the request body types: the server rejects fields they do
	// not declare, so their schemas forbid additional properties.
	closed map[reflect.Type]bool
}

func newSchemas() *schemas {
	return &schemas{components: map[string]any{}, names: map[reflect.Type]string{}, closed: map[reflect.Type]bool{}}
}

// ref returns the schema of t, registering named types as components.
func (s *schemas) ref(t reflect.Type) (map[string]any, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == timeType:
		return map[string]any{"type": "string", "format": "date-time"}, nil
	case t == rawType:
		// The audit metadata and parsed user agent: an object recorded with
		// the event, or null when there is none.
		return map[string]any{"type": []any{"object", "null"}}, nil
	case t == anyType:
		return map[string]any{}, nil
	case t.Kind() == reflect.String && t.Implements(enumType):
		return s.component(t, func() (map[string]any, error) {
			values := reflect.Zero(t).Interface().(enum).Enum()
			list := make([]any, len(values))
			for i, v := range values {
				list[i] = v
			}
			return map[string]any{"type": "string", "enum": list}, nil
		})
	case t.Kind() == reflect.Struct:
		if t.Name() == "" {
			return s.object(t)
		}
		return s.component(t, func() (map[string]any, error) { return s.object(t) })
	}
	return s.inline(t)
}

func (s *schemas) inline(t reflect.Type) (map[string]any, error) {
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}, nil
	case reflect.Bool:
		return map[string]any{"type": "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32:
		return map[string]any{"type": "integer"}, nil
	case reflect.Int64:
		return map[string]any{"type": "integer", "format": "int64"}, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return map[string]any{"type": "integer", "minimum": 0}, nil
	case reflect.Uint64:
		return map[string]any{"type": "integer", "format": "int64", "minimum": 0}, nil
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}, nil
	case reflect.Slice, reflect.Array:
		items, err := s.ref(t.Elem())
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "array", "items": items}, nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("%w: map key %s", errUnsupported, t.Key())
		}
		values, err := s.ref(t.Elem())
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "object", "additionalProperties": values}, nil
	case reflect.Interface:
		return map[string]any{}, nil
	}
	return nil, fmt.Errorf("%w: %s", errUnsupported, t)
}

// component registers t under its Go name, building its schema once, and
// returns a reference to it. Two types with one name are an error: the
// document would describe one of them under the other's name.
func (s *schemas) component(t reflect.Type, build func() (map[string]any, error)) (map[string]any, error) {
	name := t.Name()
	if owner, ok := s.names[t]; ok {
		return refTo(owner), nil
	}
	for other, taken := range s.names {
		if taken == name {
			return nil, fmt.Errorf("openapi: %s and %s are both named %s", other, t, name)
		}
	}
	s.names[t] = name
	schema, err := build()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t, err)
	}
	s.components[name] = schema
	return refTo(name), nil
}

func refTo(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

// object describes a struct as encoding/json encodes it: exported fields
// under their json names, embedded structs flattened into the parent, and a
// field required unless it is omitempty or omitzero. A pointer, map or
// interface field that is not omitted when empty can be null.
func (s *schemas) object(t reflect.Type) (map[string]any, error) {
	properties := map[string]any{}
	var required []any
	if err := s.fields(t, properties, &required); err != nil {
		return nil, err
	}
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	if s.closed[t] {
		schema["additionalProperties"] = false
	}
	return schema, nil
}

func (s *schemas) fields(t reflect.Type, properties map[string]any, required *[]any) error {
	for i := range t.NumField() {
		field := t.Field(i)
		tag, tagged := field.Tag.Lookup("json")
		name, options, _ := strings.Cut(tag, ",")
		if name == "-" && options == "" {
			continue
		}
		if field.Anonymous && !tagged {
			embedded := field.Type
			if embedded.Kind() == reflect.Pointer {
				embedded = embedded.Elem()
			}
			if embedded.Kind() == reflect.Struct {
				if err := s.fields(embedded, properties, required); err != nil {
					return err
				}
				continue
			}
		}
		if !field.IsExported() {
			continue
		}
		if name == "" {
			name = field.Name
		}
		schema, err := s.ref(field.Type)
		if err != nil {
			return fmt.Errorf("field %s: %w", field.Name, err)
		}
		optional := strings.Contains(","+options+",", ",omitempty,") || strings.Contains(","+options+",", ",omitzero,")
		if !optional && nullable(field.Type) {
			schema = map[string]any{"anyOf": []any{schema, map[string]any{"type": "null"}}}
		}
		if _, ok := properties[name]; ok {
			return fmt.Errorf("field %s: %q is declared twice", field.Name, name)
		}
		properties[name] = schema
		if !optional {
			*required = append(*required, name)
		}
	}
	return nil
}

// nullable reports whether encoding/json can write null for a value of t
// that is not omitted. Slices are not included: go-auth never encodes a nil
// list, so the document promises an array.
func nullable(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Interface:
		return true
	}
	return false
}
