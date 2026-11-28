package sqlstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// TokenRepository stores one-time verification tokens.
type TokenRepository struct {
	db        *DB
	snapshots *SnapshotCache
}

// NewTokenRepository returns a token repository.
func NewTokenRepository(db *DB) *TokenRepository {
	return &TokenRepository{db: db}
}

// Create stores a verification token.
func (r *TokenRepository) Create(ctx context.Context, t *domain.VerificationToken) error {
	// Callers construct tokens without a CreatedAt; fill it here rather than
	// relying on the column default, so GetLastByUserAndType's ORDER BY sees a
	// value the application controls and every driver agrees on.
	createdAt := t.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := r.db.ExecContext(ctx, tokenCreateQuery,
		t.ID, t.UserID, t.Email, t.TokenHash, t.Type, t.ExpiresAt, t.UsedAt, t.CodeVerifier,
		t.Attempts, t.ResendCount, createdAt, t.ContextHash, t.EncryptedPayload, uuid.NewString())
	return err
}

// scanToken reads the tokenSelectColumns list, in that order, into a token.
// Returns (nil, nil) when the row is absent, matching the repository's
// existing "missing is not an error" convention.
func scanToken(s scanner, extra ...any) (*domain.VerificationToken, error) {
	t := &domain.VerificationToken{}
	var userID sql.NullString
	var usedAt sql.NullTime
	var codeVerifier sql.NullString
	dest := []any{
		&t.ID, &userID, &t.Email, &t.TokenHash, &t.Type, &t.ExpiresAt, &usedAt,
		&t.CreatedAt, &codeVerifier, &t.Attempts, &t.ResendCount, &t.ContextHash, &t.EncryptedPayload}
	err := s.Scan(append(dest, extra...)...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if userID.Valid {
		t.UserID = &userID.String
	}
	if usedAt.Valid {
		t.UsedAt = &usedAt.Time
	}
	if codeVerifier.Valid {
		t.CodeVerifier = &codeVerifier.String
	}
	return t, nil
}

// GetByHash returns a token by hash or nil when absent.
func (r *TokenRepository) GetByHash(ctx context.Context, hash string) (*domain.VerificationToken, error) {
	return r.cachedToken(ctx, tokenByHashQuery, hash)
}

// GetByID returns a token by ID or nil when absent.
func (r *TokenRepository) GetByID(ctx context.Context, id string) (*domain.VerificationToken, error) {
	return r.cachedToken(ctx, tokenByIDQuery, id)
}

// GetLastByUserAndType returns the newest token of a type for a user.
func (r *TokenRepository) GetLastByUserAndType(ctx context.Context, userID string, tokenType domain.TokenType) (*domain.VerificationToken, error) {
	return r.cachedToken(ctx, tokenGetLastByUserAndTypeQuery, userID, tokenType)
}

// MarkUsed records when a token was used.
func (r *TokenRepository) MarkUsed(ctx context.Context, id string) error {
	_, err := r.db.execVersioned(ctx, tokenMarkUsedQuery, time.Now().UTC(), id)
	return err
}

// MarkUsedIfUnused marks a token used only when it is still unused.
func (r *TokenRepository) MarkUsedIfUnused(ctx context.Context, id string) (bool, error) {
	return affected(r.db.execVersioned(ctx, tokenMarkUsedIfUnusedQuery, time.Now().UTC(), id))
}

// ConsumeIfValid marks a matching unexpired token used.
func (r *TokenRepository) ConsumeIfValid(ctx context.Context, input storage.ConsumeTokenInput) (bool, error) {
	return affected(r.db.execVersioned(
		ctx,
		tokenConsumeIfValidQuery,
		input.UsedAt,
		input.ID,
		input.TokenHash,
		input.UserID,
		input.Type,
		input.UsedAt,
	))
}

// ConsumeIfValidUnderCap claims the exact live token within its attempt budget.
func (r *TokenRepository) ConsumeIfValidUnderCap(ctx context.Context, input storage.ConsumeTokenInput, maxAttempts int) (bool, error) {
	if input.UserID == "" {
		return affected(r.db.execVersioned(ctx, tokenConsumeUnownedUnderCapQuery, input.UsedAt, input.ID, input.TokenHash, input.Type, input.UsedAt, maxAttempts))
	}
	return affected(r.db.execVersioned(ctx, tokenConsumeIfValidUnderCapQuery,
		input.UsedAt, input.ID, input.TokenHash, input.UserID, input.Type, input.UsedAt, maxAttempts))
}

// HasValidByUserAndType reports whether a user has a valid token of the type.
func (r *TokenRepository) HasValidByUserAndType(ctx context.Context, userID string, tokenType domain.TokenType) (bool, error) {
	var exists bool
	err := r.db.QueryRowContext(ctx, tokenHasValidByUserAndTypeQuery, userID, tokenType, time.Now().UTC()).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists, nil
}

// DeleteExpired removes expired tokens.
func (r *TokenRepository) DeleteExpired(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, tokenDeleteExpiredQuery, time.Now().UTC())
	return err
}

// DeleteUnusedByID removes the specified token only while it remains unused.
func (r *TokenRepository) DeleteUnusedByID(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, tokenDeleteUnusedByIDQuery, id)
	return err
}

// DeleteUnusedByUserAndType removes unused tokens of a type for a user.
func (r *TokenRepository) DeleteUnusedByUserAndType(ctx context.Context, userID string, tokenType domain.TokenType) error {
	_, err := r.db.ExecContext(ctx, tokenDeleteUnusedByUserAndTypeQuery, userID, tokenType)
	return err
}

// affected reports whether a guarded UPDATE actually touched its row. Every
// one of these statements changes a column value when it matches, so MySQL's
// changed-rows accounting agrees with matched-rows here.
func affected(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// IncrementAttempts adds one failed attempt to a token.
func (r *TokenRepository) IncrementAttempts(ctx context.Context, id string, maxAttemptsPerChallenge int) (bool, error) {
	return affected(r.db.execVersioned(ctx, tokenIncrementAttemptsQuery, id, maxAttemptsPerChallenge))
}

// MarkUsedIfUnderCap marks a token used when its attempt count is below the cap.
func (r *TokenRepository) MarkUsedIfUnderCap(ctx context.Context, id string, maxAttemptsPerChallenge int) (bool, error) {
	return affected(r.db.execVersioned(ctx, tokenMarkUsedIfUnderCapQuery, time.Now().UTC(), id, maxAttemptsPerChallenge))
}

// UpdateForResend replaces a token's hash and expiry for resending.
func (r *TokenRepository) UpdateForResend(ctx context.Context, id string, newHash string, newExpiresAt time.Time, newCreatedAt time.Time, maxRefreshesPerChallenge, maxAttemptsPerChallenge int) (bool, error) {
	return affected(r.db.execVersioned(ctx, tokenUpdateForResendQuery,
		newHash, newExpiresAt, newCreatedAt, id, maxRefreshesPerChallenge, maxAttemptsPerChallenge))
}

// GetLastTwoFactor returns the newest challenge in the selected browser context.
func (r *TokenRepository) GetLastTwoFactor(ctx context.Context, userID string, admin bool) (*domain.VerificationToken, error) {
	predicate := "token_hash NOT LIKE 'ga-admin.%'"
	if admin {
		predicate = "token_hash LIKE 'ga-admin.%'"
	}
	query := sqlText("SELECT " + tokenSelectColumns + " FROM verification_tokens WHERE user_id=$1 AND type=$2 AND " + predicate + " ORDER BY created_at DESC LIMIT 1")
	return r.cachedToken(ctx, query, userID, domain.TokenTwoFactor)
}

// DeleteUnusedTwoFactor leaves challenges in the other browser context untouched.
func (r *TokenRepository) DeleteUnusedTwoFactor(ctx context.Context, userID string, admin bool) error {
	predicate := "token_hash NOT LIKE 'ga-admin.%'"
	if admin {
		predicate = "token_hash LIKE 'ga-admin.%'"
	}
	query := sqlText("DELETE FROM verification_tokens WHERE user_id=$1 AND type=$2 AND used_at IS NULL AND " + predicate)
	_, err := r.db.ExecContext(ctx, query, userID, domain.TokenTwoFactor)
	return err
}
