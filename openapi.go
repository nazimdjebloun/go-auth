package goauth

import (
	"errors"

	"github.com/nazimdjebloun/go-auth/internal/httperr"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/openapi"
	"github.com/nazimdjebloun/go-auth/internal/release"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
)

// ErrNoHTTPRoutes reports that the configuration mounts no HTTP routes, so
// there is no OpenAPI document to describe them: TransportServices builds
// the services alone.
var ErrNoHTTPRoutes = errors.New("goauth: TransportServices mounts no HTTP routes")

// OpenAPI returns the OpenAPI 3.1 document of the built-in routes this
// configuration mounts, as indented JSON. It resolves and validates a private
// copy like Describe, and opens no connections. The document names the
// configured cookies and lists only enabled routes, so it reveals which
// features are on; serve it only where that is acceptable.
func (c *Config) OpenAPI() ([]byte, error) {
	cfg, err := resolveConfig(c)
	if err != nil {
		return nil, err
	}
	return openAPIDocument(&cfg)
}

// OpenAPI returns the OpenAPI 3.1 document of the routes this Auth mounts.
// See Config.OpenAPI.
func (a *Auth) OpenAPI() ([]byte, error) {
	return openAPIDocument(&a.cfg)
}

func openAPIDocument(c *Config) ([]byte, error) {
	if !c.browserEnabled() {
		return nil, ErrNoHTTPRoutes
	}
	cookies := c.browser.Cookies
	return openapi.Document(openapi.Options{
		Version:              release.Version,
		ServerURL:            c.resolved.apiURL,
		Features:             routeFeatures(c),
		SessionCookie:        cookies.Name,
		AdminSessionCookie:   cookies.AdminName,
		CSRFHeader:           httpmw.CSRFHeaderName,
		SessionContextHeader: sessioncontext.Header,
		ErrorCodes:           httperr.Codes(),
	})
}
