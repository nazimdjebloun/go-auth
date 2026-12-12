package handler

import (
	"net/http"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
)

func actorSessionID(r *http.Request) string {
	if s := httpmw.Session(r.Context()); s != nil {
		return s.ID
	}
	return ""
}

func optionalAppRoleID(r *http.Request) *string {
	if id := r.URL.Query().Get("appRoleId"); id != "" {
		return &id
	}
	return nil
}

func appRequestActor(r *http.Request) api.AppPermissionActor {
	actor := api.AppPermissionActor{SessionID: actorSessionID(r)}
	if u := httpmw.User(r.Context()); u != nil {
		actor.UserID = u.ID
	}
	return actor
}

// AppLibraryPermissions returns only the fixed catalog; it never queries definitions.
func (h *Handler) AppLibraryPermissions(w http.ResponseWriter, r *http.Request) {
	if err := h.services.AppPermissions.RequireProtectedAdmin(r.Context(), appRequestActor(r)); err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.AppLibraryPermissionsResponse{Permissions: h.services.AppPermissions.LibraryPermissionCatalog()})
}

// ListAppPermissions lists installed definitions, independently of the catalog.
func (h *Handler) ListAppPermissions(w http.ResponseWriter, r *http.Request) {
	var page httpapi.Page
	offset, limit, ok := h.pagedQuery(w, r, &page, &page)
	if !ok {
		return
	}
	result, err := h.services.AppPermissions.ListPermissions(r.Context(), api.ListAppPermissionsInput{Actor: appRequestActor(r), Limit: limit, Offset: offset})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.AppPermissionListResponse{Permissions: result, Limit: appliedLimit(offset, limit), Offset: offset})
}

// ListAppRoles includes the explicit grant keys for each role.
func (h *Handler) ListAppRoles(w http.ResponseWriter, r *http.Request) {
	var page httpapi.Page
	offset, limit, ok := h.pagedQuery(w, r, &page, &page)
	if !ok {
		return
	}
	result, err := h.services.AppPermissions.ListRoles(r.Context(), api.ListAppRolesInput{Actor: appRequestActor(r), Limit: limit, Offset: offset})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, httpapi.AppRoleListResponse{Roles: result, Limit: appliedLimit(offset, limit), Offset: offset})
}

// CreateAppRole creates one custom role and its initial explicit grant set.
func (h *Handler) CreateAppRole(w http.ResponseWriter, r *http.Request) {
	var body httpapi.CreateRoleRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := h.services.AppPermissions.CreateRole(r.Context(), api.CreateAppRoleInput{Actor: appRequestActor(r), Slug: body.Slug, Name: body.Name, Description: body.Description, PermissionKeys: body.PermissionKeys})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, result)
}

// UpdateAppRole changes custom metadata or enabled state.
func (h *Handler) UpdateAppRole(w http.ResponseWriter, r *http.Request) {
	revision, ok := h.expectedRevision(w, r)
	if !ok {
		return
	}

	var body httpapi.UpdateRoleRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := h.services.AppPermissions.UpdateRole(r.Context(), api.UpdateAppRoleInput{Actor: appRequestActor(r), RoleID: r.PathValue("roleID"), ExpectedRevision: revision, Name: body.Name, Description: body.Description, IsEnabled: body.IsEnabled})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// SetAppRolePermissions replaces the complete grant set, including an empty set.
func (h *Handler) SetAppRolePermissions(w http.ResponseWriter, r *http.Request) {
	revision, ok := h.expectedRevision(w, r)
	if !ok {
		return
	}

	var body httpapi.SetRolePermissionsRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	if body.PermissionKeys == nil {
		h.writeError(w, domain.ErrInvalidInput.WithMessage("permissionKeys must be an array; use [] to clear grants"))
		return
	}
	result, err := h.services.AppPermissions.SetRolePermissions(r.Context(), api.SetAppRolePermissionsInput{Actor: appRequestActor(r), RoleID: r.PathValue("roleID"), ExpectedRevision: revision, PermissionKeys: body.PermissionKeys})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// DeleteAppRole refuses protected, default and assigned roles.
func (h *Handler) DeleteAppRole(w http.ResponseWriter, r *http.Request) {
	revision, ok := h.expectedRevision(w, r)
	if !ok {
		return
	}
	if err := h.services.AppPermissions.DeleteRole(r.Context(), api.DeleteAppRoleInput{Actor: appRequestActor(r), RoleID: r.PathValue("roleID"), ExpectedRevision: revision}); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// GetAppUserRole reports the current role and assignment revision.
func (h *Handler) GetAppUserRole(w http.ResponseWriter, r *http.Request) {
	result, err := h.services.AppPermissions.GetUserRole(r.Context(), api.GetAppUserRoleInput{Actor: appRequestActor(r), UserID: r.PathValue("userID")})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// GetAppUserAccess inspects a target account using the authenticated actor.
func (h *Handler) GetAppUserAccess(w http.ResponseWriter, r *http.Request) {
	result, err := h.services.AppPermissions.ListEffectivePermissions(r.Context(), api.ListAppEffectivePermissionsInput{
		Actor:  appRequestActor(r),
		UserID: r.PathValue("userID"),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// SetAppUserRole replaces exactly one role assignment.
func (h *Handler) SetAppUserRole(w http.ResponseWriter, r *http.Request) {
	var body httpapi.AssignRoleRequest
	if !h.decodeJSON(w, r, &body) {
		return
	}
	result, err := h.services.AppPermissions.SetUserRole(r.Context(), api.SetAppUserRoleInput{Actor: appRequestActor(r), UserID: r.PathValue("userID"), RoleID: body.RoleID, ExpectedRoleRevision: body.ExpectedRoleRevision, ExpectedAssignmentRevision: body.ExpectedAssignmentRevision})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

// AppAccess exposes informational current access for the authenticated account.
func (h *Handler) AppAccess(w http.ResponseWriter, r *http.Request) {
	result, err := h.services.AppPermissions.ListEffectivePermissions(r.Context(), api.ListAppEffectivePermissionsInput{Actor: appRequestActor(r)})
	if err != nil {
		h.writeError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}
