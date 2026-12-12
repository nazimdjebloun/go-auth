package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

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
