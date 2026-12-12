package httpapi

import (
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// LookupInviteRequest is the body of POST /auth/invite/lookup. Code is the
// token from the invitation link.
type LookupInviteRequest struct {
	Code string `json:"code"`
}

// InviteLookupResponse is the body of POST /auth/invite/lookup: the address
// the invitation was sent to.
type InviteLookupResponse struct {
	Email string `json:"email"`
}

// RegisterWithInviteRequest is the body of POST /auth/invite/register.
type RegisterWithInviteRequest struct {
	Code            string `json:"code"`
	Name            string `json:"name"`
	Password        string `json:"password"`
	ConfirmPassword string `json:"confirmPassword"`
}

// CreateInviteRequest is the body of POST /admin/invites.
type CreateInviteRequest struct {
	Email string `json:"email"`
}

// InviteFilter selects platform invitations. An empty field matches all.
type InviteFilter struct {
	// Search matches part of the address.
	Search string              `query:"search"`
	Status domain.InviteStatus `query:"status"`
}

// ListInvitesQuery is the query of GET /admin/invites.
type ListInvitesQuery struct {
	Page
	InviteFilter
	OrderBy        api.InviteSortField `query:"orderBy" default:"created_at"`
	OrderDirection api.SortDirection   `query:"orderDirection" default:"desc"`
}

// CountInvitesQuery is the query of GET /admin/invites/count.
type CountInvitesQuery struct {
	InviteFilter
}

// InviteListResponse is the body of GET /admin/invites.
type InviteListResponse struct {
	Invites []domain.Invite `json:"invites"`
	Limit   int             `json:"limit"`
	Offset  int             `json:"offset"`
}

// BulkSendInvitesRequest is the body of POST /admin/invites/bulk/send.
type BulkSendInvitesRequest struct {
	Emails []string `json:"emails"`
}

// BulkInviteIDsRequest is the body of the bulk resend, revoke and delete
// invitation routes.
type BulkInviteIDsRequest struct {
	InviteIDs []string `json:"inviteIds"`
}
