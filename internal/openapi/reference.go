package openapi

import (
	"github.com/nazimdjebloun/go-auth/internal/httperr"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/internal/release"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
)

// Reference returns the document of every built-in route under the default
// cookie names: what goauth openapi prints and openapi/openapi.json holds.
// Operations behind a feature carry x-goauth-feature.
func Reference(serverURL string) ([]byte, error) {
	return Document(Options{
		Version:              release.Version,
		ServerURL:            serverURL,
		Features:             httproutes.AllFeatures(),
		SessionCookie:        httpmw.SessionCookieName,
		AdminSessionCookie:   httpmw.AdminSessionCookieName,
		CSRFHeader:           httpmw.CSRFHeaderName,
		SessionContextHeader: sessioncontext.Header,
		ErrorCodes:           httperr.Codes(),
	})
}
