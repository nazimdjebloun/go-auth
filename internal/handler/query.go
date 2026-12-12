package handler

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
)

// enum is a string type that lists its values.
type enum interface{ Enum() []string }

var (
	timeType = reflect.TypeFor[time.Time]()
	enumType = reflect.TypeFor[enum]()
)

// decodeQuery fills v, a pointer to a struct, from the request's query
// string. A field tagged `query:"name"` reads that parameter; an untagged
// embedded struct is read as part of v. A missing or empty parameter leaves
// the field unset, so a pointer field stays nil, unless the field is tagged
// `required:"true"`, which makes it invalid_input, or `default:"value"`,
// which decodes value in its place. A value of the wrong form is
// invalid_input naming the parameter, never ignored: a filter that silently
// did nothing would return more than the caller asked for.
//
// Supported field types are string, bool, int, time.Time (RFC 3339), []string
// (comma-separated), string types with an Enum method, whose value must be
// one of the listed ones, and pointers to any of these. A `min:"n"` tag on an
// int field is its smallest accepted value.
func decodeQuery(r *http.Request, v any) error {
	return decodeQueryValue(r.URL.Query(), reflect.ValueOf(v).Elem())
}

func decodeQueryValue(query map[string][]string, v reflect.Value) error {
	t := v.Type()
	for i := range t.NumField() {
		field := t.Field(i)
		name, tagged := field.Tag.Lookup("query")
		if !tagged {
			if field.Anonymous && field.Type.Kind() == reflect.Struct {
				if err := decodeQueryValue(query, v.Field(i)); err != nil {
					return err
				}
			}
			continue
		}
		raw := ""
		if values := query[name]; len(values) > 0 {
			raw = values[0]
		}
		if raw == "" {
			if field.Tag.Get("required") == "true" {
				return domain.ErrInvalidInput.WithMessage(name + " is required")
			}
			if raw = field.Tag.Get("default"); raw == "" {
				continue
			}
		}
		target := v.Field(i)
		if target.Kind() == reflect.Pointer {
			target.Set(reflect.New(target.Type().Elem()))
			target = target.Elem()
		}
		if err := setQueryValue(target, name, raw, field.Tag.Get("min")); err != nil {
			return err
		}
	}
	return nil
}

func setQueryValue(target reflect.Value, name, raw, minimum string) error {
	switch {
	case target.Type() == timeType:
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return domain.ErrInvalidInput.WithMessage(name + " must be an RFC 3339 time")
		}
		target.Set(reflect.ValueOf(parsed))
	case target.Type().Implements(enumType):
		allowed := target.Interface().(enum).Enum()
		if !slices.Contains(allowed, raw) {
			return domain.ErrInvalidInput.WithMessage(name + " must be " + oneOf(allowed))
		}
		target.SetString(raw)
	case target.Kind() == reflect.String:
		target.SetString(raw)
	case target.Kind() == reflect.Bool:
		switch raw {
		case "true":
			target.SetBool(true)
		case "false":
			target.SetBool(false)
		default:
			return domain.ErrInvalidInput.WithMessage(name + " must be true or false")
		}
	case target.Kind() == reflect.Int:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return domain.ErrInvalidInput.WithMessage(name + " must be a whole number")
		}
		if minimum != "" {
			if least, _ := strconv.Atoi(minimum); n < least {
				return domain.ErrInvalidInput.WithMessage(fmt.Sprintf("%s must be at least %d", name, least))
			}
		}
		target.SetInt(int64(n))
	case target.Kind() == reflect.Slice && target.Type().Elem().Kind() == reflect.String:
		parts := strings.Split(raw, ",")
		target.Set(reflect.ValueOf(parts).Convert(target.Type()))
	default:
		panic(fmt.Sprintf("decodeQuery: unsupported type %s for %q", target.Type(), name))
	}
	return nil
}

// oneOf lists values as "a", "a or b" or "a, b, or c".
func oneOf(values []string) string {
	switch len(values) {
	case 1:
		return values[0]
	case 2:
		return values[0] + " or " + values[1]
	}
	return strings.Join(values[:len(values)-1], ", ") + ", or " + values[len(values)-1]
}

// optional is v, or nil when v is the zero value: a query parameter left out
// becomes the service's "no filter".
func optional[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}
