package handler

import (
	"cmp"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// AdminListSessions returns active sessions across every user: the
// admin-wide incident-response view.
func (h *Handler) AdminListSessions(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.AdminListSessionsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := adminSessionsInput(actor.ID, r, query.AdminSessionFilter)
	input.OrderBy = cmp.Or(query.OrderBy, api.SessionSortCreatedAt)
	input.OrderDirection = cmp.Or(query.OrderDirection, api.SortDescending)
	input.Offset, input.Limit = offset, limit
	result, err := h.services.Admin.ListSessions(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// AdminCountSessions returns how many sessions match the filters of
// AdminListSessions.
func (h *Handler) AdminCountSessions(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.AdminCountSessionsQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Admin.CountSessions(r.Context(), adminSessionsInput(actor.ID, r, query.AdminSessionFilter))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

func adminSessionsInput(actorID string, r *http.Request, filter httpapi.AdminSessionFilter) api.AdminListSessionsInput {
	return api.AdminListSessionsInput{
		ActorID: actorID, ActorSessionID: actorSessionID(r),
		UserID:           optional(filter.UserID),
		IP:               optional(filter.IP),
		Search:           optional(filter.Search),
		CreatedAfter:     filter.CreatedAfter,
		CreatedBefore:    filter.CreatedBefore,
		ExpiresAfter:     filter.ExpiresAfter,
		ExpiresBefore:    filter.ExpiresBefore,
		LastActiveAfter:  filter.LastActiveAfter,
		LastActiveBefore: filter.LastActiveBefore,
	}
}
