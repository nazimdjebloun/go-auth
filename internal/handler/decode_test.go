package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeStrictJSONMessages(t *testing.T) {
	type body struct {
		Email    string   `json:"email"`
		Count    int      `json:"count"`
		Revision uint64   `json:"revision"`
		Enabled  bool     `json:"enabled"`
		IDs      []string `json:"ids"`
		Ignored  string   `json:"-"`
	}
	cases := []struct {
		name, input, want string
	}{
		{"valid", `{"email":"a@example.com","ids":["x"]}`, ""},
		{"valid with trailing whitespace", "{\"email\":\"a\"}\n", ""},
		{"unknown field", `{"email":"a","username":"x"}`, `Unknown field "username"`},
		{"field excluded from JSON", `{"Ignored":"x"}`, `Unknown field "Ignored"`},
		{"empty", ``, "Request body is empty"},
		{"truncated", `{"email":`, "Request body is not valid JSON"},
		{"malformed", `{email}`, "Request body is not valid JSON"},
		{"trailing value", `{"email":"a"}{"email":"b"}`, "Expected one JSON object"},
		{"not an object", `["a"]`, "Expected one JSON object"},
		{"null", `null`, "Expected one JSON object"},
		{"trailing garbage", `{"email":"a"} x`, "Expected one JSON object"},
		{"string field", `{"email":5}`, `Field "email" must be a string`},
		{"integer field", `{"count":"5"}`, `Field "count" must be an integer`},
		{"unsigned field", `{"revision":-1}`, `Field "revision" must be a non-negative integer`},
		{"boolean field", `{"enabled":"yes"}`, `Field "enabled" must be a boolean`},
		{"array field", `{"ids":"x"}`, `Field "ids" must be an array`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var v body
			if got := decodeStrictJSON(strings.NewReader(tc.input), &v); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDecodeJSONRejectsOversizedBody(t *testing.T) {
	h := &Handler{}
	payload := `{"email":"` + strings.Repeat("a", maxBodySize) + `"}`
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(payload))
	w := httptest.NewRecorder()
	var v struct {
		Email string `json:"email"`
	}
	if h.decodeJSON(w, r, &v) {
		t.Fatal("oversized body accepted")
	}
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_json"`) || !strings.Contains(w.Body.String(), "exceeds 65536 bytes") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
