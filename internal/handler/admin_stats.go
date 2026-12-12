package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// GetAdminStats returns platform-wide counts for an admin dashboard —
// total/verified/banned/two-factor/never-logged-in users and active
// sessions. No params.
func (h *Handler) GetAdminStats(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	stats, err := h.services.Admin.GetStats(r.Context(), api.GetAdminStatsInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, stats)
}

// GetRegistrationTrend returns registrations per day over [from, to] (both
// required, RFC3339) — the data behind a registrations-over-time chart.
func (h *Handler) GetRegistrationTrend(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.StatsRangeQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	counts, err := h.services.Admin.GetRegistrationTrend(r.Context(), api.GetRegistrationTrendInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r), From: query.From, To: query.To,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.RegistrationTrendResponse{Registrations: counts})
}

// GetLoginActivity returns successful-login counts per day over [from, to]
// (both required, RFC3339) — the data behind a GitHub-commit-style login
// heatmap. Global (every user) by default; pass userId for one user's.
func (h *Handler) GetLoginActivity(w http.ResponseWriter, r *http.Request) {
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.LoginActivityQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	counts, err := h.services.Admin.GetLoginActivity(r.Context(), api.GetLoginActivityInput{
		ActorID: actor.ID, ActorSessionID: actorSessionID(r), UserID: optional(query.UserID), From: query.From, To: query.To,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.LoginActivityResponse{Logins: counts})
}
