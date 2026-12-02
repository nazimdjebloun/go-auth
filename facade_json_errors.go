package goauth

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/internal/httperr"
)

// JSONErrors wraps mux so the 404 and 405 answers ServeMux generates itself
// for paths under /auth/ and /admin/ use go-auth's JSON error envelope instead
// of plain text:
//
//	http.ListenAndServe(":8080", auth.JSONErrors(mux))
//
// GET /auth/nope then answers 404 {"error":"route_not_found",...} and GET /auth/login
// answers 405 {"error":"method_not_allowed",...}, keeping ServeMux's Allow
// header. Only requests that no registered pattern matches are affected: your
// own routes and sub-routers under those prefixes, ServeMux's canonical-path
// redirects, paths outside the prefixes and OPTIONS requests reach mux
// unchanged. A root "/" catch-all on mux matches every otherwise unmatched
// request, wrong methods on go-auth paths included, so ServeMux generates no
// 404 or 405 there and that handler keeps answering. These responses carry the
// configured CORS headers so a cross-origin client can read them.
//
// JSONErrors registers nothing, so it cannot conflict with application routes;
// go-auth does not add /auth/ or /admin/ catch-alls itself for that reason.
// Service-only instances return mux unchanged.
func (a *Auth) JSONErrors(mux *http.ServeMux) http.Handler {
	if !a.cfg.browserEnabled() {
		return mux
	}
	fallback := a.corsMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(&routeErrorWriter{ResponseWriter: w, auth: a}, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions || !libraryPath(r.URL.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		// A registered pattern, or the target of a canonical-path redirect,
		// means mux does not answer with its own 404 or 405.
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		fallback.ServeHTTP(w, r)
	})
}

// routeErrorWriter replaces ServeMux's plain-text 404 and 405 bodies with the
// JSON envelope. Other statuses pass through untouched.
type routeErrorWriter struct {
	http.ResponseWriter
	auth     *Auth
	replaced bool
}

func (w *routeErrorWriter) WriteHeader(status int) {
	switch status {
	case http.StatusNotFound:
		w.replace(status, "route_not_found", "No route matches this request")
	case http.StatusMethodNotAllowed:
		w.replace(status, "method_not_allowed", "This route does not accept the request method; see the Allow header")
	default:
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *routeErrorWriter) replace(status int, code, message string) {
	w.replaced = true
	// http.Error has already set a plain-text type and dropped Content-Length;
	// httperr.Write sets the JSON type. Allow survives for 405.
	httperr.Write(w.ResponseWriter, status, code, message, w.auth.cfg.logger)
}

func (w *routeErrorWriter) Write(body []byte) (int, error) {
	if w.replaced {
		return len(body), nil // ServeMux's plain-text body
	}
	return w.ResponseWriter.Write(body)
}

func (w *routeErrorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
