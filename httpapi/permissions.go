package httpapi

import "github.com/nazimdjebloun/go-auth/domain"

// CreateRoleRequest is the body of the routes that create an app or
// organization role with its first grants.
type CreateRoleRequest struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	PermissionKeys []string `json:"permissionKeys,omitempty"`
}

// UpdateRoleRequest is the body of the routes that change an app or
// organization role. A missing field keeps its value.
type UpdateRoleRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	IsEnabled   *bool   `json:"isEnabled,omitempty"`
}

// SetRolePermissionsRequest is the body of the routes that replace a role's
// grants. PermissionKeys is required; [] clears the grants.
type SetRolePermissionsRequest struct {
	PermissionKeys []string `json:"permissionKeys"`
}

// AssignRoleRequest is the body of the routes that give an account its one
// app role or a member its one organization role. Both revisions are the
// ones the caller last read, so a concurrent change is a conflict instead of
// being overwritten.
type AssignRoleRequest struct {
	RoleID                     string `json:"roleId"`
	ExpectedRoleRevision       uint64 `json:"expectedRoleRevision"`
	ExpectedAssignmentRevision uint64 `json:"expectedAssignmentRevision"`
}

// AppLibraryPermissionsResponse is the body of
// GET /admin/authorization/library-permissions: the permissions go-auth
// defines.
type AppLibraryPermissionsResponse struct {
	Permissions []domain.AppLibraryPermissionDefinition `json:"permissions"`
}

// AppPermissionListResponse is the body of GET /admin/authorization/permissions.
type AppPermissionListResponse struct {
	Permissions []domain.AppPermission `json:"permissions"`
	Limit       int                    `json:"limit"`
	Offset      int                    `json:"offset"`
}

// AppRoleListResponse is the body of GET /admin/authorization/roles.
type AppRoleListResponse struct {
	Roles  []domain.AppRole `json:"roles"`
	Limit  int              `json:"limit"`
	Offset int              `json:"offset"`
}

// OrgLibraryPermissionsResponse is the body of the organization permission
// library route: the permissions go-auth defines.
type OrgLibraryPermissionsResponse struct {
	Permissions []domain.OrgLibraryPermissionDefinition `json:"permissions"`
}

// OrgPermissionListResponse is the body of an organization's permission
// list.
type OrgPermissionListResponse struct {
	Permissions []domain.OrgPermission `json:"permissions"`
	Limit       int                    `json:"limit"`
	Offset      int                    `json:"offset"`
}

// OrgRoleListResponse is the body of an organization's role list.
type OrgRoleListResponse struct {
	Roles  []domain.OrgPermissionRole `json:"roles"`
	Limit  int                        `json:"limit"`
	Offset int                        `json:"offset"`
}
