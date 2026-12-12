package handler

import (
	"cmp"
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

// Platform-admin oversight of orgs: list/view/mutate any organization
// regardless of the caller's own membership in it. These call OrgService
// (not AdminService) — see service/org_admin.go for why. Every handler here
// mirrors the h.services.Org == nil guard used by the self-service org
// handlers in org.go, even though in practice these routes are only ever
// mounted when Org is non-nil (Mount only registers them inside
// `if a.orgService != nil`).

// AdminListOrgs returns organizations visible to administrators.
func (h *Handler) AdminListOrgs(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.AdminListOrgsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := adminOrgsInput(actor.ID, r, query.AdminOrgFilter)
	input.OrderBy = cmp.Or(query.OrderBy, api.OrgSortName)
	input.OrderDirection = cmp.Or(query.OrderDirection, api.SortAscending)
	input.Offset, input.Limit = offset, limit
	result, err := h.services.Org.AdminListOrgs(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// AdminCountOrgs returns how many organizations match the filters of
// AdminListOrgs.
func (h *Handler) AdminCountOrgs(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.AdminCountOrgsQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Org.CountOrgs(r.Context(), adminOrgsInput(actor.ID, r, query.AdminOrgFilter))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

func adminOrgsInput(actorID string, r *http.Request, filter httpapi.AdminOrgFilter) api.AdminListOrgsInput {
	return api.AdminListOrgsInput{
		ActorID: actorID, ActorSessionID: actorSessionID(r),
		Search:        optional(filter.Search),
		CreatedAfter:  filter.CreatedAfter,
		CreatedBefore: filter.CreatedBefore,
	}
}

// AdminGetOrg returns one organization to an administrator.
func (h *Handler) AdminGetOrg(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	orgID := r.PathValue("orgID")
	org, err := h.services.Org.AdminGetOrg(r.Context(), api.AdminGetOrgInput{OrgID: orgID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, org)
}

// AdminListOrgMembers returns an organization's members to an administrator.
func (h *Handler) AdminListOrgMembers(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListOrgMembersQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := adminOrgMembersInput(actor.ID, r, query.MemberFilter)
	input.OrderBy = cmp.Or(query.OrderBy, api.OrgMemberSortJoinedAt)
	input.OrderDirection = cmp.Or(query.OrderDirection, api.SortAscending)
	input.Offset, input.Limit = offset, limit
	result, err := h.services.Org.AdminListOrgMembers(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// AdminCountOrgMembers returns how many members match the filters of
// AdminListOrgMembers.
func (h *Handler) AdminCountOrgMembers(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountOrgMembersQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Org.AdminCountOrgMembers(r.Context(), adminOrgMembersInput(actor.ID, r, query.MemberFilter))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

func adminOrgMembersInput(actorID string, r *http.Request, filter httpapi.MemberFilter) api.AdminListOrgMembersInput {
	return api.AdminListOrgMembersInput{
		OrgID: r.PathValue("orgID"), ActorID: actorID, ActorSessionID: actorSessionID(r),
		Role: optional(filter.Role), Search: optional(filter.Search),
	}
}

// AdminAddOrgMember adds a user to an organization as an administrator.
func (h *Handler) AdminAddOrgMember(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	orgID := r.PathValue("orgID")

	var body httpapi.AddOrgMemberRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Org.AdminAddMember(r.Context(), api.AdminAddMemberInput{
		OrgID:   orgID,
		UserID:  body.UserID,
		Role:    body.Role,
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
	}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, httpapi.MessageResponse{Message: "Member added"})
}

// AdminDeleteOrg deletes an organization as an administrator.
func (h *Handler) AdminDeleteOrg(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	orgID := r.PathValue("orgID")
	if err := h.services.Org.AdminDeleteOrg(r.Context(), api.AdminOrgActionInput{OrgID: orgID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Organization deleted"})
}

// AdminRemoveOrgMember removes an organization member as an administrator.
func (h *Handler) AdminRemoveOrgMember(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	orgID := r.PathValue("orgID")
	userID := r.PathValue("userID")
	if err := h.services.Org.AdminRemoveMember(r.Context(), api.AdminRemoveMemberInput{OrgID: orgID, UserID: userID, ActorID: actor.ID, ActorSessionID: actorSessionID(r)}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Member removed"})
}

// AdminUpdateOrgMemberRole changes an organization member's role as an administrator.
func (h *Handler) AdminUpdateOrgMemberRole(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	orgID := r.PathValue("orgID")
	userID := r.PathValue("userID")

	var body httpapi.UpdateMemberRoleRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}

	if err := h.services.Org.AdminUpdateMemberRole(r.Context(), api.AdminUpdateMemberRoleInput{
		OrgID:   orgID,
		UserID:  userID,
		NewRole: body.Role,
		ActorID: actor.ID, ActorSessionID: actorSessionID(r),
	}); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.MessageResponse{Message: "Role updated"})
}

// AdminListUserOrgs returns a user's organizations to an administrator.
func (h *Handler) AdminListUserOrgs(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.ListOrgsQuery
	offset, limit, ok := h.pagedQuery(w, r, &query, &query.Page)
	if !ok {
		return
	}
	input := adminUserOrgsInput(actor.ID, r, query.OrgFilter)
	input.OrderBy = cmp.Or(query.OrderBy, api.UserOrgSortName)
	input.OrderDirection = cmp.Or(query.OrderDirection, api.SortAscending)
	input.Offset, input.Limit = offset, limit
	result, err := h.services.Org.AdminListUserOrgs(r.Context(), input)
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// AdminCountUserOrgs returns how many of a user's organizations match the
// filters of AdminListUserOrgs.
func (h *Handler) AdminCountUserOrgs(w http.ResponseWriter, r *http.Request) {
	if h.services.Org == nil {
		h.writeError(w, domain.ErrOrganizationsDisabled)
		return
	}
	actor := httpmw.User(r.Context())
	if actor == nil {
		h.writeError(w, domain.ErrUnauthorized)
		return
	}
	var query httpapi.CountOrgsQuery
	if !h.decodeQueryOrFail(w, r, &query) {
		return
	}
	n, err := h.services.Org.AdminCountUserOrgs(r.Context(), adminUserOrgsInput(actor.ID, r, query.OrgFilter))
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.CountResponse{Count: n})
}

func adminUserOrgsInput(actorID string, r *http.Request, filter httpapi.OrgFilter) api.AdminListUserOrgsInput {
	return api.AdminListUserOrgsInput{
		ActorID: actorID, ActorSessionID: actorSessionID(r),
		UserID: r.PathValue("userID"),
		Search: optional(filter.Search),
		Role:   optional(filter.Role),
	}
}
