package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// AdminListAuditLogs returns audit events visible to administrators.
func (h *Handler) AdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListAuditLogsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := auditLogsInput(actor.ID, r, query.AuditLogFilter, query.AuditTargetFilter)
	input.Offset, input.Limit = offset, limit
	h.listAuditLogs(w, r, input)
}

// AdminCountAuditLogs returns how many audit events match the filters of
// AdminListAuditLogs.
func (h *Handler) AdminCountAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountAuditLogsQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	h.countAuditLogs(w, r, auditLogsInput(actor.ID, r, query.AuditLogFilter, query.AuditTargetFilter))
}

// AdminListUserAuditLogs returns audit events for one user.
func (h *Handler) AdminListUserAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListUserAuditLogsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := auditLogsInput(actor.ID, r, query.AuditLogFilter, httpapi.AuditTargetFilter{TargetUserID: r.PathValue("userID")})
	input.Offset, input.Limit = offset, limit
	h.listAuditLogs(w, r, input)
}

// AdminCountUserAuditLogs returns how many audit events for one user match
// the filters of AdminListUserAuditLogs.
func (h *Handler) AdminCountUserAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountUserAuditLogsQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	h.countAuditLogs(w, r, auditLogsInput(actor.ID, r, query.AuditLogFilter, httpapi.AuditTargetFilter{TargetUserID: r.PathValue("userID")}))
}

func auditLogsInput(actorID string, r *http.Request, filter httpapi.AuditLogFilter, target httpapi.AuditTargetFilter) api.AdminListAuditLogsInput {
	return api.AdminListAuditLogsInput{
		ActorID: actorID, ActorSessionID: actorSessionID(r),
		EventTypes:      filter.EventType,
		EventActorID:    optional(filter.ActorID),
		EventActorEmail: optional(filter.ActorEmail),
		TargetUserID:    optional(target.TargetUserID),
		TargetEmail:     optional(target.TargetEmail),
		SessionID:       optional(filter.SessionID),
		OrgID:           optional(filter.OrgID),
		DeviceType:      optional(filter.DeviceType),
		IP:              optional(filter.IP),
		Success:         filter.Success,
		Search:          optional(filter.Search),
		FromDate:        filter.From,
		ToDate:          filter.To,
	}
}

func (h *Handler) listAuditLogs(w http.ResponseWriter, r *http.Request, input api.AdminListAuditLogsInput) {
	result, err := h.services.Admin.ListAuditLogs(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

func (h *Handler) countAuditLogs(w http.ResponseWriter, r *http.Request, input api.AdminListAuditLogsInput) {
	n, err := h.services.Admin.CountAuditLogs(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}
