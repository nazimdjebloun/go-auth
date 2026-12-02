package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/nazimdjebloun/go-auth/domain"
)

// decodeJSON reads a request body that holds exactly one JSON value and only
// the fields v declares. Every JSON route uses it, so a misspelled or
// unsupported field is rejected the same way everywhere instead of being
// silently dropped. It writes the 400 invalid_json response itself and reports
// whether the handler should continue.
func (h *Handler) decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
	if message := decodeStrictJSON(r.Body, v); message != "" {
		h.writeError(w, domain.ErrInvalidJSON.WithMessage(message))
		return false
	}
	return true
}

// decodeStrictJSON returns an empty string on success, otherwise the client
// message describing why the body was rejected.
func decodeStrictJSON(body io.Reader, v any) string {
	d := json.NewDecoder(body)
	var raw json.RawMessage
	if err := d.Decode(&raw); err != nil {
		return decodeErrorMessage(err)
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err != nil && !errors.As(err, new(*json.SyntaxError)) {
			return decodeErrorMessage(err)
		}
		return "Expected one JSON object"
	}
	// A bare null would decode into the zero value without an error.
	if raw[0] != '{' {
		return "Expected one JSON object"
	}
	fields := json.NewDecoder(bytes.NewReader(raw))
	fields.DisallowUnknownFields()
	if err := fields.Decode(v); err != nil {
		return decodeErrorMessage(err)
	}
	return ""
}

func decodeErrorMessage(err error) string {
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, io.EOF):
		return "Request body is empty"
	case errors.As(err, &tooLarge):
		return fmt.Sprintf("Request body exceeds %d bytes", tooLarge.Limit)
	case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
		return "Request body is not valid JSON"
	case errors.As(err, &typeErr):
		if typeErr.Field == "" {
			return "Expected one JSON object"
		}
		return fmt.Sprintf("Field %q must be %s", typeErr.Field, jsonKind(typeErr.Type))
	}
	// encoding/json reports unknown fields only as text.
	if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return "Unknown field " + field
	}
	return "Invalid request body"
}

func jsonKind(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "a boolean"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return "an integer"
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "a non-negative integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Slice, reflect.Array:
		return "an array"
	default:
		return "an object"
	}
}
