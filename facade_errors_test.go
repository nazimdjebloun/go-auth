package goauth

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/domain"
)

// An application handler that calls go-auth from Go answers a failure the way
// the built-in route for it does: same status, same body, same headers.
func TestWriteErrorAnswersLikeTheBuiltInRoute(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	builtIn := f.request(t, http.MethodPost, "/auth/refresh", "", "", http.StatusUnauthorized)

	w := httptest.NewRecorder()
	f.a.WriteError(w, domain.ErrRefreshTokenRequired)
	if w.Code != builtIn.Code || w.Body.String() != builtIn.Body.String() {
		t.Fatalf("WriteError: %d %s; built-in route: %d %s", w.Code, w.Body.String(), builtIn.Code, builtIn.Body.String())
	}
	for _, header := range []string{"Content-Type", "X-Content-Type-Options"} {
		if w.Header().Get(header) != builtIn.Header().Get(header) {
			t.Errorf("%s: WriteError %q, built-in route %q", header, w.Header().Get(header), builtIn.Header().Get(header))
		}
	}
}

func TestWriteErrorAndHTTPStatusUseTheCodeStatus(t *testing.T) {
	a := buildAuth(t, minimalOpts()...)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{domain.ErrCodeExpired, http.StatusGone, "code_expired"},
		{domain.ErrOrgForbidden, http.StatusForbidden, "org_forbidden"},
		{domain.ErrUnauthorized, http.StatusUnauthorized, "unauthorized"},
		// errors.As finds the code through wrapping.
		{fmt.Errorf("register: %w", domain.ErrEmailExists), http.StatusConflict, "email_exists"},
	} {
		w := httptest.NewRecorder()
		a.WriteError(w, tc.err)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), `"error":"`+tc.code+`"`) {
			t.Errorf("WriteError(%v) = %d %s, want %d %s", tc.err, w.Code, w.Body.String(), tc.status, tc.code)
		}
		if got := HTTPStatus(tc.err); got != tc.status {
			t.Errorf("HTTPStatus(%v) = %d, want %d", tc.err, got, tc.status)
		}
	}
}

// Any other error is a 500 with the generic envelope; its text goes to the
// configured logger, never to the client.
func TestWriteErrorHidesAndLogsAnUnknownError(t *testing.T) {
	var logs bytes.Buffer
	a := buildAuth(t, append(minimalOpts(), WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))...)
	secret := errors.New("dial tcp 10.0.0.5:5432: connection refused")

	w := httptest.NewRecorder()
	a.WriteError(w, secret)
	if w.Code != http.StatusInternalServerError || w.Body.String() != "{\"error\":\"internal_error\",\"message\":\"Internal server error\"}\n" {
		t.Fatalf("WriteError(unknown) = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(logs.String(), "10.0.0.5") {
		t.Fatalf("the cause was not logged: %s", logs.String())
	}
	if HTTPStatus(secret) != http.StatusInternalServerError || HTTPStatus(nil) != http.StatusInternalServerError {
		t.Fatal("HTTPStatus of a non-go-auth error is not 500")
	}
}
