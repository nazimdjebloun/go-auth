package httpapi

import (
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// UserFilter selects accounts for the admin user list. An empty field
// matches all.
type UserFilter struct {
	// Email is an exact address.
	Email string `query:"email"`
	// Search matches part of the name or address.
	Search string      `query:"search"`
	Role   domain.Role `query:"role"`
	// AppRoleID is the app role assigned to the account, with app
	// permissions on.
	AppRoleID        string `query:"appRoleId"`
	IsBanned         *bool  `query:"isBanned"`
	IsVerified       *bool  `query:"isVerified"`
	TwoFactorEnabled *bool  `query:"twoFactorEnabled"`
	// NeverLoggedIn, when true, selects accounts that have never signed in;
	// false selects all.
	NeverLoggedIn bool `query:"neverLoggedIn"`
	// LastLoginBefore selects accounts whose last sign-in is before it.
	LastLoginBefore *time.Time `query:"lastLoginBefore"`
}

// ListUsersQuery is the query of GET /admin/users.
type ListUsersQuery struct {
	Page
	UserFilter
	OrderBy        api.UserSortField `query:"orderBy" default:"created_at"`
	OrderDirection api.SortDirection `query:"orderDirection" default:"desc"`
}

// CountUsersQuery is the query of GET /admin/users/count.
type CountUsersQuery struct {
	UserFilter
}

// CreateUserRequest is the body of POST /admin/users. With app permissions
// on, the account gets AppRoleID at ExpectedRoleRevision; otherwise Role.
type CreateUserRequest struct {
	Email                string      `json:"email"`
	Password             string      `json:"password"`
	Name                 string      `json:"name"`
	Role                 domain.Role `json:"role,omitempty"`
	AppRoleID            string      `json:"appRoleId,omitempty"`
	ExpectedRoleRevision uint64      `json:"expectedRoleRevision,omitempty"`
}

// UpdateUserRoleRequest is the body of PATCH /admin/users/{userID}/role.
// With app permissions on, it assigns AppRoleID at the two revisions;
// otherwise it sets Role.
type UpdateUserRoleRequest struct {
	Role                       domain.Role `json:"role,omitempty"`
	AppRoleID                  string      `json:"appRoleId,omitempty"`
	ExpectedRoleRevision       uint64      `json:"expectedRoleRevision,omitempty"`
	ExpectedAssignmentRevision uint64      `json:"expectedAssignmentRevision,omitempty"`
}

// AdminSessionFilter selects sessions across the platform. An empty field
// matches all.
type AdminSessionFilter struct {
	UserID string `query:"userId"`
	IP     string `query:"ip"`
	// Search matches part of the IP or the user agent.
	Search           string     `query:"search"`
	CreatedAfter     *time.Time `query:"createdAfter"`
	CreatedBefore    *time.Time `query:"createdBefore"`
	ExpiresAfter     *time.Time `query:"expiresAfter"`
	ExpiresBefore    *time.Time `query:"expiresBefore"`
	LastActiveAfter  *time.Time `query:"lastActiveAfter"`
	LastActiveBefore *time.Time `query:"lastActiveBefore"`
}

// AdminListSessionsQuery is the query of GET /admin/sessions.
type AdminListSessionsQuery struct {
	Page
	AdminSessionFilter
	OrderBy        api.SessionSortField `query:"orderBy" default:"created_at"`
	OrderDirection api.SortDirection    `query:"orderDirection" default:"desc"`
}

// AdminCountSessionsQuery is the query of GET /admin/sessions/count.
type AdminCountSessionsQuery struct {
	AdminSessionFilter
}

// AuditLogFilter selects audit events. An empty field matches all.
type AuditLogFilter struct {
	// EventType is a comma-separated list of event types.
	EventType  []string `query:"eventType"`
	ActorID    string   `query:"actorId"`
	ActorEmail string   `query:"actorEmail"`
	SessionID  string   `query:"sessionId"`
	OrgID      string   `query:"orgId"`
	DeviceType string   `query:"deviceType"`
	IP         string   `query:"ip"`
	Success    *bool    `query:"success"`
	// Search matches part of the event type, details, IP or user agent.
	Search string     `query:"search"`
	From   *time.Time `query:"from"`
	To     *time.Time `query:"to"`
}

// AuditTargetFilter selects audit events by the account they concern.
type AuditTargetFilter struct {
	TargetUserID string `query:"targetUserId"`
	TargetEmail  string `query:"targetEmail"`
}

// ListAuditLogsQuery is the query of GET /admin/audit-logs.
type ListAuditLogsQuery struct {
	Page
	AuditLogFilter
	AuditTargetFilter
}

// CountAuditLogsQuery is the query of GET /admin/audit-logs/count.
type CountAuditLogsQuery struct {
	AuditLogFilter
	AuditTargetFilter
}

// ListUserAuditLogsQuery is the query of
// GET /admin/users/{userID}/audit-logs. The path names the target account.
type ListUserAuditLogsQuery struct {
	Page
	AuditLogFilter
}

// CountUserAuditLogsQuery is the query of
// GET /admin/users/{userID}/audit-logs/count.
type CountUserAuditLogsQuery struct {
	AuditLogFilter
}

// StatsRangeQuery is the period of a daily statistic.
type StatsRangeQuery struct {
	From time.Time `query:"from" required:"true"`
	To   time.Time `query:"to" required:"true"`
}

// LoginActivityQuery is the query of GET /admin/stats/logins. Without
// UserID it counts every account's sign-ins.
type LoginActivityQuery struct {
	StatsRangeQuery
	UserID string `query:"userId"`
}

// RegistrationTrendResponse is the body of GET /admin/stats/registrations.
type RegistrationTrendResponse struct {
	Registrations []api.DailyCount `json:"registrations"`
}

// LoginActivityResponse is the body of GET /admin/stats/logins.
type LoginActivityResponse struct {
	Logins []api.DailyCount `json:"logins"`
}

// BulkUserIDsRequest is the body of the bulk user routes.
type BulkUserIDsRequest struct {
	UserIDs []string `json:"userIds"`
}
