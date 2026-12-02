package goauth

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/internal/httperr"
)

// WriteError writes err the way go-auth's own routes do: the JSON envelope
// {"error": code, "message": message} with the status of the error's code, so
// an application handler that calls go-auth from Go answers a failure the same
// way the built-in route for it would. An error that is not a
// *domain.AuthError is logged with the configured logger and answered as
// 500 internal_error, without its detail.
func (a *Auth) WriteError(w http.ResponseWriter, err error) {
	httperr.WriteError(w, err, a.cfg.logger)
}

// HTTPStatus is the status WriteError answers err with: the status of its
// *domain.AuthError code, or 500 for any other error. The status of every
// code is listed in the error handling documentation.
func HTTPStatus(err error) int {
	return httperr.Status(err)
}
