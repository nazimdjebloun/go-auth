package httpapi

import "github.com/nazimdjebloun/go-auth/domain"

// ListSessionsQuery is the query of GET /auth/sessions.
type ListSessionsQuery struct {
	Page
}

// SessionListResponse is the body of GET /auth/sessions and
// GET /admin/users/{userID}/sessions. CurrentSessionID is the caller's own
// session, set only on /auth/sessions.
type SessionListResponse struct {
	Sessions         []domain.Session `json:"sessions"`
	Total            int              `json:"total"`
	Limit            int              `json:"limit"`
	Offset           int              `json:"offset"`
	CurrentSessionID string           `json:"currentSessionId,omitempty"`
}

// RevokeSessionsRequest is the body of POST /auth/sessions/revoke.
type RevokeSessionsRequest struct {
	SessionIDs []string `json:"sessionIds"`
}

// RevokeSessionsResponse is the body of POST /auth/sessions/revoke: how many
// of the named sessions were revoked.
type RevokeSessionsResponse struct {
	Revoked int `json:"revoked"`
}
