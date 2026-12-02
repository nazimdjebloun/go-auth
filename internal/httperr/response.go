package httperr

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/nazimdjebloun/go-auth/domain"
)

// WriteError writes err as the common envelope with the status of its code.
// An error that is not a *domain.AuthError is logged and answered as 500
// internal_error, so no internal detail reaches the client.
func WriteError(w http.ResponseWriter, err error, logger *slog.Logger) {
	var authErr *domain.AuthError
	if errors.As(err, &authErr) {
		write(w, StatusFor(authErr.Code), authErr, logger)
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("writeError: non-AuthError reached the HTTP layer", "err", err)
	write(w, http.StatusInternalServerError, domain.ErrInternal, logger)
}

// Status is the HTTP status WriteError would answer err with.
func Status(err error) int {
	var authErr *domain.AuthError
	if errors.As(err, &authErr) {
		return StatusFor(authErr.Code)
	}
	return http.StatusInternalServerError
}

// write emits the common error envelope. It takes an AuthError, never a code
// string, so every code written comes from a domain sentinel.
func write(w http.ResponseWriter, status int, e *domain.AuthError, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(e); err != nil {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("failed to encode JSON error response", "err", err, "status", status)
	}
}
