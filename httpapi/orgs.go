package httpapi

import (
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// CreateOrgRequest is the body of POST /auth/orgs.
type CreateOrgRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// UpdateOrgRequest is the body of PATCH /auth/orgs/{orgID}. A missing field
// keeps its value.
type UpdateOrgRequest struct {
	Name *string `json:"name,omitempty"`
	Slug *string `json:"slug,omitempty"`
}

// OrgFilter selects organizations a user belongs to. An empty field matches
// all.
type OrgFilter struct {
	// Search matches part of the name or slug.
	Search string `query:"search"`
	// Role is the user's role in the organization.
	Role domain.OrgRole `query:"role"`
}

// ListOrgsQuery is the query of GET /auth/orgs and
// GET /admin/users/{userID}/orgs.
type ListOrgsQuery struct {
	Page
	OrgFilter
	OrderBy        api.UserOrgSortField `query:"orderBy" default:"name"`
	OrderDirection api.SortDirection    `query:"orderDirection" default:"asc"`
}

// CountOrgsQuery is the query of GET /auth/orgs/count and
// GET /admin/users/{userID}/orgs/count.
type CountOrgsQuery struct {
	OrgFilter
}

// MemberFilter selects organization members. An empty field matches all.
type MemberFilter struct {
	// Search matches part of the member's name or address.
	Search string         `query:"search"`
	Role   domain.OrgRole `query:"role"`
}

// ListOrgMembersQuery is the query of the organization member lists.
type ListOrgMembersQuery struct {
	Page
	MemberFilter
	OrderBy        api.OrgMemberSortField `query:"orderBy" default:"joined_at"`
	OrderDirection api.SortDirection      `query:"orderDirection" default:"asc"`
}

// CountOrgMembersQuery is the query of the organization member counts.
type CountOrgMembersQuery struct {
	MemberFilter
}

// UpdateMemberRoleRequest is the body of the routes that change a member's
// role.
type UpdateMemberRoleRequest struct {
	Role domain.OrgRole `json:"role"`
}

// SetActiveOrgRequest is the body of PUT /auth/orgs/active.
type SetActiveOrgRequest struct {
	OrgID string `json:"orgId"`
}

// CreateOrgInviteRequest is the body of POST /auth/orgs/{orgID}/invites.
// With organization permissions on, the invitation grants OrgRoleID at
// ExpectedRoleRevision; otherwise it grants Role.
type CreateOrgInviteRequest struct {
	Email                string         `json:"email"`
	OrgRoleID            string         `json:"orgRoleId,omitempty"`
	ExpectedRoleRevision uint64         `json:"expectedRoleRevision,omitempty"`
	Role                 domain.OrgRole `json:"role,omitempty"`
}

// AcceptOrgInviteRequest is the body of POST /auth/orgs/invites/accept. Code
// is the token from the invitation link.
type AcceptOrgInviteRequest struct {
	Code string `json:"code"`
}

// OrgInviteStatus selects open organization invitations by whether they
// can still be accepted.
type OrgInviteStatus string

// Organization invitation states a list can select.
const (
	OrgInvitePending OrgInviteStatus = "pending"
	OrgInviteExpired OrgInviteStatus = "expired"
)

// Enum returns the organization invitation states a list can select.
func (OrgInviteStatus) Enum() []string {
	return []string{string(OrgInvitePending), string(OrgInviteExpired)}
}

// OrgInviteFilter selects organization invitations. An empty field matches
// all.
type OrgInviteFilter struct {
	// Search matches part of the invited address.
	Search string `query:"search"`
	// Role is the role the invitation grants.
	Role   domain.OrgRole  `query:"role"`
	Status OrgInviteStatus `query:"status"`
}

// ListOrgInvitesQuery is the query of GET /auth/orgs/{orgID}/invites.
type ListOrgInvitesQuery struct {
	Page
	OrgInviteFilter
	OrderBy        api.OrgInviteSortField `query:"orderBy" default:"created_at"`
	OrderDirection api.SortDirection      `query:"orderDirection" default:"desc"`
}

// CountOrgInvitesQuery is the query of GET /auth/orgs/{orgID}/invites/count.
type CountOrgInvitesQuery struct {
	OrgInviteFilter
}

// AdminOrgFilter selects organizations across the platform. An empty field
// matches all.
type AdminOrgFilter struct {
	// Search matches part of the name or slug.
	Search        string     `query:"search"`
	CreatedAfter  *time.Time `query:"createdAfter"`
	CreatedBefore *time.Time `query:"createdBefore"`
}

// AdminListOrgsQuery is the query of GET /admin/orgs.
type AdminListOrgsQuery struct {
	Page
	AdminOrgFilter
	OrderBy        api.OrgSortField  `query:"orderBy" default:"name"`
	OrderDirection api.SortDirection `query:"orderDirection" default:"asc"`
}

// AdminCountOrgsQuery is the query of GET /admin/orgs/count.
type AdminCountOrgsQuery struct {
	AdminOrgFilter
}

// AddOrgMemberRequest is the body of POST /admin/orgs/{orgID}/members.
type AddOrgMemberRequest struct {
	UserID string         `json:"userId"`
	Role   domain.OrgRole `json:"role"`
}
