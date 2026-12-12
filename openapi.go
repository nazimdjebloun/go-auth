package goauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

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

// OpenAPIHandler returns a handler that serves OpenAPI's document as
// application/json, for an application that chooses to publish it:
//
//	openAPI, err := auth.OpenAPIHandler()
//	if err != nil {
//		return err
//	}
//	mux.Handle("GET /openapi.json", openAPI)
//
// go-auth mounts no such route itself, because the document reveals which
// features are on. The handler sends an ETag and answers If-None-Match with
// 304 Not Modified.
func (a *Auth) OpenAPIHandler() (http.Handler, error) {
	doc, err := a.OpenAPI()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(doc)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(doc))
	}), nil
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
