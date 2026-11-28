package api

import (
	"encoding/json"
	"time"
)

// AuditLogEntry is a persisted audit event returned by audit queries.
type AuditLogEntry struct {
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	Severity      string          `json:"severity"`
	Success       bool            `json:"success"`
	ActorID       *string         `json:"actorId,omitempty"`
	TargetUserID  *string         `json:"targetUserId,omitempty"`
	SessionID     *string         `json:"sessionId,omitempty"`
	OrgID         *string         `json:"orgId,omitempty"`
	IP            string          `json:"ip,omitempty"`
	UserAgent     string          `json:"userAgent,omitempty"`
	ParsedUA      json.RawMessage `json:"parsedUA,omitempty"`
	RequestID     string          `json:"requestId,omitempty"`
	CorrelationID string          `json:"correlationId,omitempty"`
	Metadata      json.RawMessage `json:"metadata,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
}

// ListAuditLogsInput narrows a Trusted().AuditLog query. Its filters match
// AdminListAuditLogsInput's but take IDs only: Trusted() checks no caller and
// resolves no email. List pages with Offset and Limit; Count and CountByDay
// ignore them.
type ListAuditLogsInput struct {
	// EventTypes matches any of the listed event types; empty means all.
	EventTypes   []string
	EventActorID *string
	TargetUserID *string
	SessionID    *string
	OrgID        *string
	// DeviceType matches the parsed user agent's device type exactly:
	// "mobile", "desktop", "tablet" or "bot".
	DeviceType *string
	IP         *string
	Success    *bool
	// Search substring-matches metadata, user agent, IP and event type.
	Search   *string
	FromDate *time.Time
	ToDate   *time.Time
	Offset   int
	// Limit 0 selects 50; larger values are capped at 200.
	Limit int
}

// DailyCount is one bucket of a day-by-day aggregate — the shape both
// UserRepository.CountByDay and AuditLogRepository.CountByDay return, for
// building a registrations-over-time chart or a GitHub-style login heatmap
// without pulling raw rows client-side.
type DailyCount struct {
	Date  time.Time `json:"date"` // truncated to day, UTC
	Count int       `json:"count"`
}
