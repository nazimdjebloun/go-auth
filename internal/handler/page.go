package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

// parsePage reads the offset and limit query parameters every list takes. A
// missing value is 0, which the service turns into the list's default; the
// service also checks the range. A value that is not a whole number is
// invalid_input instead of being ignored, and so is limit=0: some lists once
// read it as "no limit", so it must not quietly become the default.
func parsePage(r *http.Request) (offset, limit int, err error) {
	query := r.URL.Query()
	if raw := query.Get("offset"); raw != "" {
		if offset, err = strconv.Atoi(raw); err != nil {
			return 0, 0, domain.ErrInvalidInput.WithMessage("offset must be a whole number")
		}
	}
	if raw := query.Get("limit"); raw != "" {
		if limit, err = strconv.Atoi(raw); err != nil {
			return 0, 0, domain.ErrInvalidInput.WithMessage("limit must be a whole number")
		}
		if limit == 0 {
			return 0, 0, domain.ErrInvalidInput.WithMessage("limit must be at least 1")
		}
	}
	return offset, limit, nil
}

// pageQuery is parsePage for a handler, writing the error itself. Some
// handlers also serve their list's /count route, which counts every match and
// ignores paging, so a count request skips it.
func (h *Handler) pageQuery(w http.ResponseWriter, r *http.Request) (offset, limit int, ok bool) {
	if strings.HasSuffix(r.URL.Path, "/count") {
		return 0, 0, true
	}
	offset, limit, err := parsePage(r)
	if err != nil {
		h.writeError(w, err)
		return 0, 0, false
	}
	return offset, limit, true
}

// appliedLimit is the limit a list ran with, for responses the service does
// not shape: the default when none was asked for. The service has already
// accepted offset and limit, so the rule cannot fail here.
func appliedLimit(offset, limit int) int {
	applied, err := service.PageLimit(offset, limit)
	if err != nil {
		return limit
	}
	return applied
}

// decodeQueryOrFail is decodeQuery for a handler, writing the error itself.
func (h *Handler) decodeQueryOrFail(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := decodeQuery(r, v); err != nil {
		h.writeError(w, err)
		return false
	}
	return true
}

// pagedQuery decodes a list's query into v, whose embedded page is page, and
// returns the page it asks for. A missing limit is 0, which the service turns
// into the list's default.
func (h *Handler) pagedQuery(w http.ResponseWriter, r *http.Request, v any, page *httpapi.Page) (offset, limit int, ok bool) {
	if !h.decodeQueryOrFail(w, r, v) {
		return 0, 0, false
	}
	if page.Limit != nil {
		limit = *page.Limit
	}
	return page.Offset, limit, true
}
