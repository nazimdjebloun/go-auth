package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/nazimdjebloun/go-auth/domain"
)

// expectedRevision accepts one strong, positive decimal revision tag. Wildcards,
// weak tags and lists cannot stand in for the exact state the caller reviewed.
func (h *Handler) expectedRevision(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	values := r.Header.Values("If-Match")
	if len(values) == 1 && !r.URL.Query().Has("expectedRevision") {
		value := strings.TrimSpace(values[0])
		if len(value) > 2 && value[0] == '"' && value[len(value)-1] == '"' {
			raw := value[1 : len(value)-1]
			revision, err := strconv.ParseUint(raw, 10, 64)
			if err == nil && revision > 0 && strconv.FormatUint(revision, 10) == raw {
				return revision, true
			}
		}
	}
	h.writeError(w, domain.ErrInvalidInput.WithMessage(`If-Match must contain one quoted positive revision, for example "1"; expectedRevision query parameters are not accepted`))
	return 0, false
}
