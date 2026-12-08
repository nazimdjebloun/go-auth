package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

var _ storage.SessionRepository = (*SessionRepository)(nil)

// SessionRepository stores user sessions.
type SessionRepository struct {
	db             *DB
	log            *slog.Logger
	appPermissions bool
	snapshots      *SnapshotCache
}

// NewSessionRepository returns a session repository.
func NewSessionRepository(db *DB) *SessionRepository {
	return &SessionRepository{db: db, log: slog.Default()}
}

// WithAppPermissions omits the fixed account role from joined user reads.
// Configure once during wiring, before serving requests.
func (r *SessionRepository) WithAppPermissions() *SessionRepository {
	r.appPermissions = true
	return r
}

// WithLogger sets the logger used for refresh-token events.
func (r *SessionRepository) WithLogger(logger *slog.Logger) *SessionRepository {
	r.log = logger
	return r
}

// scanSession populates s from a row. ParsedUA is not a stored column — it's
// derived fresh from UserAgent on every read, so the on-disk format is never
// coupled to domain.UserAgentInfo's JSON tags (which can and do change; see
// CHANGELOG). This also means a session always reflects the current
// UA-parsing logic, never a parse frozen at the row's creation time.
// sessionScanDest lists the scan targets for sessionCols, in that exact order.
// Shared with GetByTokenHashWithUser's join so the two cannot drift.
func sessionScanDest(s *domain.Session) []any {
	return []any{
		&s.ID, &s.UserID, &s.TokenHash, &s.RefreshTokenHash, &s.PreviousRefreshHash,
		&s.IP, &s.UserAgent, &s.IsRevoked, &s.ExpiresAt, &s.RefreshExpiresAt,
		&s.RefreshRotatedAt, &s.CreatedAt, &s.RevokedAt, &s.LastActiveAt,
		&s.ActiveOrgID, &s.ActiveOrgRole,
		&s.TwoFactorVerifiedAt,
	}
}

// finishSession derives the non-stored fields. Call after any scan that used
// sessionScanDest.
func finishSession(s *domain.Session) {
	if s.UserAgent != "" {
		s.ParsedUA = domain.ParseUserAgent(s.UserAgent)
	}
}

func scanSession(s *domain.Session, sc interface{ Scan(dest ...any) error }) error {
	if err := sc.Scan(sessionScanDest(s)...); err != nil {
		return err
	}
	finishSession(s)
	return nil
}

// GetByTokenHashWithUser returns a session and its owning user in one query.
// AuthMiddleware needs both on every authenticated request, and the user is
// always the one the session points at, so fetching them separately is two
// round trips where the second's WHERE clause is already known from the
// first's result. Returns (nil, nil, nil) when no session matches — the same
// "missing is not an error" contract as GetByTokenHash.
//
// The join is inner, so a session whose user row is gone reads the same as no
// session at all. That matches what the callers already did with that case:
// both treated a missing user as an authentication failure.
func (r *SessionRepository) GetByTokenHashWithUser(ctx context.Context, hash string) (*domain.Session, *domain.User, error) {
	if _, inTx := txFromContext(ctx); r.snapshots != nil && !inTx {
		return r.cachedSessionWithUser(ctx, hash)
	}
	s := &domain.Session{}
	u := &domain.User{}
	var n userNullables

	dest := append(sessionScanDest(s), userScanDest(u, &n)...)
	if err := r.db.QueryRowContext(ctx, sessionWithUserByTokenHashQuery, hash).Scan(dest...); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	finishSession(s)
	finishUser(u, &n)
	if r.appPermissions {
		u.Role = ""
	}
	return s, u, nil
}

// GetByID resolves a session's current ownership and assurance without a raw token.
// In a transaction, a shared locking read prevents a MySQL repeatable-read
// snapshot from retaining revoked sessions or removed second-factor assurance.
func (r *SessionRepository) GetByID(ctx context.Context, id string) (*domain.Session, error) {
	if _, inTx := txFromContext(ctx); r.snapshots != nil && !inTx {
		return r.cachedSession(ctx, "id=$1", id)
	}
	s := &domain.Session{}
	query := "SELECT " + sessionCols + " FROM sessions WHERE id=$1"
	if _, inTx := txFromContext(ctx); inTx {
		switch r.db.Driver() {
		case "mysql", "postgres", "pgx":
			query += " FOR SHARE"
		}
	}
	err := scanSession(s, r.db.QueryRowContext(ctx, query, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// LockByID holds an initiating session through an account credential mutation.
// The caller must first lock the owning user, keeping credential lock order.
func (r *SessionRepository) LockByID(ctx context.Context, id string) (*domain.Session, error) {
	if _, ok := txFromContext(ctx); !ok {
		return nil, fmt.Errorf("session lock requires a transaction")
	}
	query := "SELECT " + sessionCols + " FROM sessions WHERE id=$1"
	if r.db.Driver() != "sqlite" && r.db.Driver() != "sqlite3" {
		query += " FOR UPDATE"
	}
	s := &domain.Session{}
	err := scanSession(s, r.db.QueryRowContext(ctx, query, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Create stores a session.
func (r *SessionRepository) Create(ctx context.Context, s *domain.Session) error {
	_, err := r.db.ExecContext(ctx, sessionCreateQuery,
		s.ID, s.UserID, s.TokenHash, s.RefreshTokenHash, s.PreviousRefreshHash,
		s.IP, s.UserAgent, s.IsRevoked, s.ExpiresAt, s.RefreshExpiresAt,
		s.RefreshRotatedAt, s.CreatedAt, s.RevokedAt, s.LastActiveAt,
		s.ActiveOrgID, s.ActiveOrgRole, s.TwoFactorVerifiedAt, uuid.NewString())
	return err
}

// GetByTokenHash returns a session by access-token hash or nil when absent.
func (r *SessionRepository) GetByTokenHash(ctx context.Context, hash string) (*domain.Session, error) {
	return r.cachedSession(ctx, "token_hash=$1", hash)
}

// GetByRefreshHash returns a session by refresh-token hash or nil when absent.
func (r *SessionRepository) GetByRefreshHash(ctx context.Context, hash string) (*domain.Session, error) {
	return r.cachedSession(ctx, "refresh_token_hash=$1", hash)
}

// GetByPreviousRefreshHash returns a session by its previous refresh-token hash.
func (r *SessionRepository) GetByPreviousRefreshHash(ctx context.Context, hash string) (*domain.Session, error) {
	return r.cachedSession(ctx, "prev_refresh_token_hash=$1", hash)
}

// LockAndGetByRefreshHash locks and returns a session by refresh-token hash.
func (r *SessionRepository) LockAndGetByRefreshHash(ctx context.Context, hash string) (*domain.Session, error) {
	query := sessionByRefreshHashQuery
	if r.db.Driver() == "postgres" {
		query += " FOR UPDATE"
	}
	s := &domain.Session{}
	err := scanSession(s, r.db.QueryRowContext(ctx, query, hash))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return s, err
}

// ListAllByUserID returns all active sessions for a user.
func (r *SessionRepository) ListAllByUserID(ctx context.Context, userID string) ([]domain.Session, error) {
	now := time.Now().UTC()

	rows, err := r.db.QueryContext(ctx, sessionListByUserQuery, userID, now)
	if err != nil {
		return nil, err
	}

	var sessions []domain.Session
	for rows.Next() {
		var s domain.Session
		if err := scanSession(&s, rows); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sessions = append(sessions, s)
	}
	if sessions == nil {
		sessions = []domain.Session{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("session list close: %w", err)
	}
	return sessions, nil
}

// ListByUserID returns a page of active sessions for a user and the total count.
func (r *SessionRepository) ListByUserID(ctx context.Context, userID string, offset, limit int) ([]domain.Session, int, error) {
	now := time.Now().UTC()

	var total int
	if err := r.db.QueryRowContext(ctx, sessionCountByUserQuery, userID, now).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.db.QueryContext(ctx, sessionListByUserPaginatedQuery, userID, now, limit, offset)
	if err != nil {
		return nil, 0, err
	}

	var sessions []domain.Session
	for rows.Next() {
		var s domain.Session
		if err := scanSession(&s, rows); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		sessions = append(sessions, s)
	}
	if sessions == nil {
		sessions = []domain.Session{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, fmt.Errorf("paginated session list close: %w", err)
	}
	return sessions, total, nil
}

// sessionOrderByWhitelist maps a caller-supplied OrderBy to the actual
// column — never interpolate the raw value into SQL.
var sessionOrderByWhitelist = map[string]string{
	"created_at":     "created_at",
	"expires_at":     "expires_at",
	"last_active_at": "last_active_at",
}

// buildAllWhere is ListAll's filter->SQL translation. The base condition
// (not revoked, not yet expired) always applies — ListAll lists *active*
// sessions, admin-wide; a caller wanting to look back at expired/revoked
// sessions needs a different method, not a filter flag here.
func (r *SessionRepository) buildAllWhere(filter storage.SessionFilter, now time.Time) (string, []any) {
	where := []string{"is_revoked = false", "expires_at > $1"}
	args := []any{now}
	argIdx := 2

	if filter.UserID != nil {
		where = append(where, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, *filter.UserID)
		argIdx++
	}
	if filter.IP != nil && *filter.IP != "" {
		where = append(where, fmt.Sprintf("ip_address = $%d", argIdx))
		args = append(args, *filter.IP)
		argIdx++
	}
	if filter.Search != nil && *filter.Search != "" {
		searchTerm := likeContains(*filter.Search)
		op := "ILIKE"
		if r.db.UsesPositionalParams() {
			op = "LIKE"
		}
		// Two placeholders, not one reused twice — see UserRepository.buildWhere
		// for why (DB.Rebind rewrites positionally for mysql/sqlite).
		where = append(where, fmt.Sprintf("(ip_address %s $%d"+likeEscape+" OR user_agent %s $%d"+likeEscape+")", op, argIdx, op, argIdx+1))
		args = append(args, searchTerm, searchTerm)
		argIdx += 2
	}
	if filter.CreatedAfter != nil {
		where = append(where, fmt.Sprintf("created_at >= $%d", argIdx))
		args = append(args, *filter.CreatedAfter)
		argIdx++
	}
	if filter.CreatedBefore != nil {
		where = append(where, fmt.Sprintf("created_at <= $%d", argIdx))
		args = append(args, *filter.CreatedBefore)
		argIdx++
	}
	if filter.ExpiresAfter != nil {
		where = append(where, fmt.Sprintf("expires_at >= $%d", argIdx))
		args = append(args, *filter.ExpiresAfter)
		argIdx++
	}
	if filter.ExpiresBefore != nil {
		where = append(where, fmt.Sprintf("expires_at <= $%d", argIdx))
		args = append(args, *filter.ExpiresBefore)
		argIdx++
	}
	if filter.LastActiveAfter != nil {
		where = append(where, fmt.Sprintf("last_active_at >= $%d", argIdx))
		args = append(args, *filter.LastActiveAfter)
		argIdx++
	}
	if filter.LastActiveBefore != nil {
		where = append(where, fmt.Sprintf("last_active_at <= $%d", argIdx))
		args = append(args, *filter.LastActiveBefore)
	}

	return strings.Join(where, " AND "), args
}

// CountAll returns how many sessions match filter (Offset/Limit ignored).
func (r *SessionRepository) CountAll(ctx context.Context, filter storage.SessionFilter) (int, error) {
	whereClause, args := r.buildAllWhere(filter, time.Now().UTC())
	var total int
	q := fmt.Sprintf("SELECT COUNT(*) FROM sessions WHERE %s", whereClause)
	if err := r.db.QueryRowContext(ctx, q, args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

// ListAll returns sessions matching the filter.
func (r *SessionRepository) ListAll(ctx context.Context, filter storage.SessionFilter) ([]domain.Session, error) {
	now := time.Now().UTC()
	whereClause, args := r.buildAllWhere(filter, now)
	argIdx := len(args) + 1

	orderCol := sessionOrderByWhitelist[string(filter.OrderBy)]
	if orderCol == "" {
		orderCol = "created_at"
	}
	orderDir := "DESC"
	if filter.OrderDirection == api.SortAscending {
		orderDir = "ASC"
	}

	query := fmt.Sprintf("SELECT %s FROM sessions WHERE %s ORDER BY %s %s",
		sessionCols, whereClause, orderCol, orderDir)
	if filter.Limit > 0 {
		query = fmt.Sprintf("%s LIMIT $%d OFFSET $%d", query, argIdx, argIdx+1)
		args = append(args, filter.Limit, filter.Offset)
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}

	sessions := []domain.Session{}
	for rows.Next() {
		var s domain.Session
		if err := scanSession(&s, rows); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sessions = append(sessions, s)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("all session list close: %w", err)
	}
	return sessions, nil
}

// Delete removes a session by access-token hash.
func (r *SessionRepository) Delete(ctx context.Context, tokenHash string) error {
	_, err := r.db.ExecContext(ctx, sessionDeleteByTokenHashQuery, tokenHash)
	return err
}

// DeleteByID removes a session by ID.
func (r *SessionRepository) DeleteByID(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, sessionDeleteByIDQuery, id)
	return err
}

// RevokeByIDForUser removes one of a user's sessions by ID.
func (r *SessionRepository) RevokeByIDForUser(ctx context.Context, id, userID string) (bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, sessionRevokeByIDForUserQuery, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RevokeManyForUser removes the valid session IDs owned by a user.
func (r *SessionRepository) RevokeManyForUser(ctx context.Context, ids []string, userID string) (int, error) {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, err := uuid.Parse(id); err == nil {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(valid))
	args := make([]any, 0, len(valid)+1)
	args = append(args, userID)
	for i, id := range valid {
		placeholders[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, id)
	}
	query := fmt.Sprintf("DELETE FROM sessions WHERE user_id = $1 AND id IN (%s)", strings.Join(placeholders, ", "))
	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// DeleteAllForUser removes every session for a user.
func (r *SessionRepository) DeleteAllForUser(ctx context.Context, userID string) error {
	_, err := r.db.ExecContext(ctx, sessionDeleteByUserQuery, userID)
	return err
}

// DeleteAllForUserExcept removes every user session except the given session.
func (r *SessionRepository) DeleteAllForUserExcept(ctx context.Context, userID string, exceptSessionID string) error {
	_, err := r.db.ExecContext(ctx, sessionDeleteByUserExceptQuery, userID, exceptSessionID)
	return err
}

// DeleteExpired removes expired sessions.
func (r *SessionRepository) DeleteExpired(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, sessionDeleteExpiredQuery, time.Now().UTC())
	return err
}

// UpdateLastActiveAt records activity for a session.
func (r *SessionRepository) UpdateLastActiveAt(ctx context.Context, tokenHash string) error {
	_, err := r.db.execVersioned(ctx, sessionUpdateLastActiveQuery, time.Now().UTC(), tokenHash)
	return err
}

// ---------------------------------------------------------------------------
// Refresh token rotation
// ---------------------------------------------------------------------------

// UpdateRefreshToken rotates a session's access and refresh tokens.
func (r *SessionRepository) UpdateRefreshToken(ctx context.Context, input storage.UpdateRefreshInput) (*domain.Session, error) {
	now := input.RotatedAt

	// Collision guard: reject degenerate inputs that would cause silent
	// no-ops (NewRefreshHash == OldRefreshHash makes UPDATE match on
	// the new hash, so rotation writes the same hash back) or token-type
	// confusion (NewRefreshHash == NewTokenHash).
	if input.NewRefreshHash == input.OldRefreshHash {
		return nil, errors.New("rotate session: new refresh hash equals the old one")
	}
	if input.NewRefreshHash == input.NewTokenHash {
		return nil, errors.New("rotate session: refresh hash equals the session token hash")
	}

	var maxLifetimeCut time.Time
	if input.MaxLifetime > 0 {
		maxLifetimeCut = now.Add(-input.MaxLifetime)
	} else {
		maxLifetimeCut = time.Unix(0, 0)
	}
	var idleCut time.Time
	if input.IdleTTL > 0 {
		idleCut = now.Add(-input.IdleTTL)
	} else {
		idleCut = time.Unix(0, 0)
	}

	if r.db.Driver() == "mysql" {
		return r.updateRefreshTokenNoReturning(ctx, input, now, maxLifetimeCut, idleCut)
	}

	return r.updateRefreshTokenReturning(ctx, input, now, maxLifetimeCut, idleCut)
}

// updateRefreshTokenReturning uses a single atomic UPDATE...RETURNING
// (PostgreSQL, SQLite).
func (r *SessionRepository) updateRefreshTokenReturning(ctx context.Context, input storage.UpdateRefreshInput, now, maxLifetimeCut, idleCut time.Time) (*domain.Session, error) {
	session := &domain.Session{}
	err := scanSession(session, r.db.queryVersioned(ctx, sessionRotateRefreshQuery,
		input.NewTokenHash, input.NewRefreshHash, now, input.NewExpiresAt,
		input.OldRefreshHash, now, maxLifetimeCut, idleCut))
	if err == nil {
		return session, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	return r.classifyRefreshFailure(ctx, input, now, maxLifetimeCut, idleCut)
}

// updateRefreshTokenNoReturning uses ExecContext + RowsAffected (MySQL).
func (r *SessionRepository) updateRefreshTokenNoReturning(ctx context.Context, input storage.UpdateRefreshInput, now, maxLifetimeCut, idleCut time.Time) (*domain.Session, error) {
	result, err := r.db.execVersioned(ctx, sessionRotateRefreshNoReturningQuery,
		input.NewTokenHash, input.NewRefreshHash, now, input.NewExpiresAt,
		input.OldRefreshHash, now, maxLifetimeCut, idleCut)
	if err != nil {
		return nil, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		// Without the count, success and a lost rotation race look alike;
		// classifying it as either would misreport the refresh.
		return nil, fmt.Errorf("refresh rotation: rows affected: %w", err)
	}
	if rows == 1 {
		return r.GetByRefreshHash(ctx, input.NewRefreshHash)
	}
	return r.classifyRefreshFailure(ctx, input, now, maxLifetimeCut, idleCut)
}

func (r *SessionRepository) classifyRefreshFailure(ctx context.Context, input storage.UpdateRefreshInput, now, maxLifetimeCut, idleCut time.Time) (*domain.Session, error) {
	session, err := r.GetByRefreshHash(ctx, input.OldRefreshHash)
	if err != nil {
		return nil, err
	}

	if session != nil {
		if session.IsRevoked {
			return nil, domain.ErrSessionRevoked
		}
		if !now.Before(session.RefreshExpiresAt) {
			return nil, domain.ErrRefreshTokenExpired
		}
		if input.MaxLifetime > 0 && !now.Before(session.CreatedAt.Add(input.MaxLifetime)) {
			return nil, domain.ErrSessionLifetimeExceeded
		}
		if input.IdleTTL > 0 && !session.LastActiveAt.After(idleCut) {
			return nil, domain.ErrSessionExpired
		}

		// INVARIANT VIOLATION: old hash is still current, no WHERE
		// guard rejects it, yet UPDATE...RETURNING returned 0 rows.
		r.log.Error("refresh rotation invariant violation: UPDATE returned 0 rows but all WHERE guards pass",
			"session_id", session.ID,
			"user_id", session.UserID,
			"is_revoked", session.IsRevoked,
			"refresh_expires_at", session.RefreshExpiresAt,
			"created_at", session.CreatedAt,
			"now", now,
			"max_lifetime_cut", maxLifetimeCut,
			"idle_cut", idleCut,
		)
		return nil, errors.New("rotate session: the guarded update matched no row although the session was still valid")
	}

	// Old hash not current — check previous hash
	prev, err := r.GetByPreviousRefreshHash(ctx, input.OldRefreshHash)
	if err != nil {
		return nil, err
	}

	if prev != nil {
		if input.GraceWindow > 0 && prev.RefreshRotatedAt != nil && now.Sub(*prev.RefreshRotatedAt) < input.GraceWindow {
			// Debug: concurrent requests after an expiry (a page load) routinely
			// race here, and the auth middleware authenticates the losers.
			r.log.Debug("refresh token reuse in grace window",
				"user_id", prev.UserID,
				"session_id", prev.ID,
			)
			return nil, domain.ErrRefreshTokenUsed
		}

		r.log.Warn("refresh token reuse theft suspected",
			"user_id", prev.UserID,
			"session_id", prev.ID,
		)
		if revokeErr := r.DeleteByID(ctx, prev.ID); revokeErr != nil {
			return nil, fmt.Errorf("revoke session after refresh-token reuse detection: %w", revokeErr)
		}
		return nil, &storage.ErrRefreshTokenReused{UserID: prev.UserID, SessionID: prev.ID}
	}

	return nil, domain.ErrRefreshTokenInvalid
}

// UpdateActiveOrgRoleForUser updates the active organization role in matching sessions.
func (r *SessionRepository) UpdateActiveOrgRoleForUser(ctx context.Context, userID, orgID string, newRole domain.OrgRole) error {
	_, err := r.db.execVersioned(ctx, sessionUpdateActiveOrgRoleQuery, string(newRole), userID, orgID)
	return err
}

// ClearActiveOrgForUser clears an organization from a user's active sessions.
func (r *SessionRepository) ClearActiveOrgForUser(ctx context.Context, userID, orgID string) error {
	_, err := r.db.execVersioned(ctx, sessionClearActiveOrgForUserQuery, userID, orgID)
	return err
}

// ClearActiveOrg clears the active organization from a session.
func (r *SessionRepository) ClearActiveOrg(ctx context.Context, sessionID string) error {
	_, err := r.db.execVersioned(ctx, sessionClearActiveOrgQuery, sessionID)
	return err
}

// ClearActiveOrgForAllMembers clears an organization from every active session.
func (r *SessionRepository) ClearActiveOrgForAllMembers(ctx context.Context, orgID string) error {
	_, err := r.db.execVersioned(ctx, sessionClearActiveOrgForAllMembersQuery, orgID)
	return err
}

// SetActiveOrg sets the active organization and role for a session.
func (r *SessionRepository) SetActiveOrg(ctx context.Context, sessionID, orgID string, role domain.OrgRole) error {
	_, err := r.db.execVersioned(ctx, sessionSetActiveOrgQuery, orgID, string(role), sessionID)
	return err
}
