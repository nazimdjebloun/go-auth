package httperr

import (
	"net/http"
	"strings"
	"testing"
)

// A disabled feature has one signal: 503 with a *_disabled code, including
// sign_in_method_disabled for a sign-in method turned off in configuration.
func TestFeatureDisabledCodesShareOneStatus(t *testing.T) {
	for code, status := range byCode {
		if strings.HasSuffix(code, "_disabled") && status != http.StatusServiceUnavailable {
			t.Errorf("%s maps to %d, want 503", code, status)
		}
	}
}
