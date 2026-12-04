package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// SessionService manages user sessions.
type SessionService struct {
	repo      storage.SessionRepository
	tokenGen  storage.TokenGenerator
	config    SessionConfig
	log       *slog.Logger
	audit     AuditPublisher
	txManager storage.TxManager
	now       func() time.Time
}

// SessionConfig configures session lifetimes and token rotation.
type SessionConfig struct {
	RequireEmailVerification bool
	CookieName               string
	RefreshCookieName        string
	Domain                   string
	Path                     string
	Secure                   bool
	SameSite                 http.SameSite
	Duration                 time.Duration
	IdleTTL                  time.Duration
	RefreshTTL               time.Duration
	MaxLifetime              time.Duration // 0 = no max lifetime
	GraceWindow              time.Duration
	TouchDebounce            time.Duration // min interval between last_active_at updates
	Logger                   *slog.Logger
	Audit                    AuditPublisher
}

// DefaultSessionConfig returns the default session settings.
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		CookieName:        "goauth_session",
		RefreshCookieName: "goauth_refresh",
		Path:              "/",
		Secure:            true,
		SameSite:          http.SameSiteLaxMode,
		Duration:          7 * 24 * time.Hour,
		IdleTTL:           7 * 24 * time.Hour,
		RefreshTTL:        30 * 24 * time.Hour,
		GraceWindow:       5 * time.Second,
		TouchDebounce:     5 * time.Minute,
	}
}

// NewSessionService returns a session service.
// It panics if txManager is nil, including a typed nil.
func NewSessionService(
	txManager storage.TxManager,
	repo storage.SessionRepository,
	tokenGen storage.TokenGenerator,
	config SessionConfig,
) *SessionService {
	requireTxManager(txManager)
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &SessionService{
		txManager: txManager,
		repo:      repo,
		tokenGen:  tokenGen,
		config:    config,
		log:       logger,
		audit:     config.Audit,
		now:       time.Now,
	}
}

func (s *SessionService) withTx(ctx context.Context, fn func(context.Context) error) error {
	return s.txManager.WithTx(ctx, fn)
}

// Create creates a session without second-factor assurance. Privileged HTTP
// access requires a session issued by TwoFactorService.Verify by default.
func (s *SessionService) Create(ctx context.Context, input api.CreateSessionInput) (*api.SessionResult, error) {
	return s.create(ctx, input.UserID, input.IP, input.UserAgent, false)
}

// CreateFixtureSession issues a session as a sign-in that completed its
// second factor would. Only the goauthtest package calls it.
func (s *SessionService) CreateFixtureSession(ctx context.Context, input api.CreateSessionInput) (*api.SessionResult, error) {
	return s.create(ctx, input.UserID, input.IP, input.UserAgent, true)
}

func (s *SessionService) create(ctx context.Context, userID, ip, userAgent string, twoFactorVerified bool) (*api.SessionResult, error) {
	sessionToken, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("session create token: %w", err)
	}

	refreshToken, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("session create refresh: %w", err)
	}

	sessionToken = sessioncontext.Bind(sessioncontext.Current(ctx), sessionToken)
	refreshToken = sessioncontext.Bind(sessioncontext.Current(ctx), refreshToken)
	now := s.now().UTC()
	session := &domain.Session{
		ID:                  uuid.New().String(),
		UserID:              userID,
		TokenHash:           hashToken(sessionToken),
		RefreshTokenHash:    hashToken(refreshToken),
		PreviousRefreshHash: "",
		IP:                  ip,
		UserAgent:           userAgent,
		ParsedUA:            domain.ParseUserAgent(userAgent),
		ExpiresAt:           now.Add(s.config.Duration),
		RefreshExpiresAt:    now.Add(s.config.RefreshTTL),
		CreatedAt:           now,
		LastActiveAt:        now,
	}
	if twoFactorVerified {
		session.TwoFactorVerifiedAt = &now
	}

	err = s.withTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.Create(txCtx, session); err != nil {
			return fmt.Errorf("session create: %w", err)
		}
		if s.audit != nil {
			if err := s.audit.Record(txCtx, audit.NewSessionEvent(audit.EventSessionCreated, userID, session.ID, net.ParseIP(ip), userAgent)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.log.Info("session created", "user_id", userID, "session_id", session.ID)

	return &api.SessionResult{Session: session, SessionToken: sessionToken, RefreshToken: refreshToken}, nil
}

// RefreshSession rotates a session using its refresh token.
func (s *SessionService) RefreshSession(ctx context.Context, rawRefreshToken string) (*api.SessionResult, error) {
	if !sessioncontext.Matches(ctx, rawRefreshToken) {
		return nil, domain.ErrRefreshTokenInvalid
	}
	ctx = sessioncontext.With(ctx, sessioncontext.Of(rawRefreshToken))
	hash := hashToken(rawRefreshToken)

	newSessionToken, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("refresh gen session: %w", err)
	}

	newRefreshToken, err := s.tokenGen.Generate()
	if err != nil {
		return nil, fmt.Errorf("refresh gen refresh: %w", err)
	}

	newSessionToken = sessioncontext.Bind(sessioncontext.Current(ctx), newSessionToken)
	newRefreshToken = sessioncontext.Bind(sessioncontext.Current(ctx), newRefreshToken)
	now := s.now().UTC()
	var session *domain.Session
	var reused *storage.ErrRefreshTokenReused
	err = s.withTx(ctx, func(txCtx context.Context) error {
		rotated, rotateErr := s.repo.UpdateRefreshToken(txCtx, storage.UpdateRefreshInput{
			OldRefreshHash: hash,
			NewTokenHash:   hashToken(newSessionToken),
			NewRefreshHash: hashToken(newRefreshToken),
			NewExpiresAt:   now.Add(s.config.Duration),
			RotatedAt:      now,
			MaxLifetime:    s.config.MaxLifetime,
			IdleTTL:        s.config.IdleTTL,
			GraceWindow:    s.config.GraceWindow,
		})
		if errors.As(rotateErr, &reused) {
			// Reuse detection deletes the session. Commit that deletion even
			// though the caller must receive a revoked-session error.
			return nil
		}
		if rotateErr != nil {
			return rotateErr
		}
		if s.audit != nil {
			if recordErr := s.audit.Record(txCtx, audit.NewSessionEvent(audit.EventSessionRefreshed, rotated.UserID, rotated.ID, nil, "")); recordErr != nil {
				return recordErr
			}
		}
		session = rotated
		return nil
	})
	if err != nil {
		return nil, err
	}
	if reused != nil {
		s.log.Warn("refresh token reuse detected", "user_id", reused.UserID, "session_id", reused.SessionID)
		if s.audit != nil {
			if recordErr := s.audit.Record(ctx, audit.NewSessionReuseDetectedEvent(reused.UserID, reused.SessionID)); recordErr != nil {
				return nil, recordErr
			}
		}
		return nil, domain.ErrSessionRevoked
	}

	s.log.Info("refresh token rotated", "user_id", session.UserID, "session_id", session.ID)
	return &api.SessionResult{Session: session, SessionToken: newSessionToken, RefreshToken: newRefreshToken}, nil
}

// RotatedSession returns the live session, and its user, whose refresh token was
// rawRefreshToken until a rotation less than GraceWindow ago. Concurrent
// requests that present the same refresh token race to rotate it; the losers
// receive ErrRefreshTokenUsed from RefreshSession and can authenticate as
// the session the winner rotated. It issues no credentials: the winner's
// response carries the new tokens. Unknown tokens, tokens rotated outside the
// window and a disabled window return ErrRefreshTokenInvalid; reuse detection
// and revocation stay with RefreshSession. The session must still pass the
// ordinary liveness rules.
func (s *SessionService) RotatedSession(ctx context.Context, rawRefreshToken string) (*domain.Session, *domain.User, error) {
	if s.config.GraceWindow <= 0 || !sessioncontext.Matches(ctx, rawRefreshToken) {
		return nil, nil, domain.ErrRefreshTokenInvalid
	}
	session, err := s.repo.GetByPreviousRefreshHash(ctx, hashToken(rawRefreshToken))
	if err != nil {
		return nil, nil, fmt.Errorf("session rotated lookup: %w", err)
	}
	// Mirrors the repository's grace classification, including a rotation
	// timestamp slightly ahead of this node's clock.
	if session == nil || session.RefreshRotatedAt == nil ||
		s.now().UTC().Sub(*session.RefreshRotatedAt) >= s.config.GraceWindow {
		return nil, nil, domain.ErrRefreshTokenInvalid
	}
	// Reload by the current access-token hash for the owning user and the
	// latest row; a row rotated again or deleted since then is no longer usable.
	current, user, err := s.repo.GetByTokenHashWithUser(ctx, session.TokenHash)
	if err != nil {
		return nil, nil, fmt.Errorf("session rotated lookup: %w", err)
	}
	if current == nil || current.ID != session.ID {
		return nil, nil, domain.ErrRefreshTokenInvalid
	}
	if err := s.checkSession(current); err != nil {
		return nil, nil, err
	}
	return current, user, nil
}

// checkSession applies the liveness rules to an already-loaded session. Shared
// by Validate and ValidateWithUser so the two can never disagree about what
// counts as a usable session.
func (s *SessionService) checkSession(session *domain.Session) error {
	if session == nil {
		return domain.ErrSessionNotFound
	}
	if session.IsRevoked {
		return domain.ErrSessionExpired
	}
	now := s.now().UTC()
	if now.After(session.ExpiresAt) {
		return domain.ErrSessionExpired
	}
	if s.config.IdleTTL > 0 && !now.Before(session.LastActiveAt.Add(s.config.IdleTTL)) {
		return domain.ErrSessionExpired
	}
	if s.config.MaxLifetime > 0 && !now.Before(session.CreatedAt.Add(s.config.MaxLifetime)) {
		return domain.ErrSessionLifetimeExceeded
	}
	return nil
}

// ValidateBrowserSnapshot applies liveness rules to the row already loaded by
// CSRF binding. Authentication still checks the owning user's current state.
func (s *SessionService) ValidateBrowserSnapshot(session *domain.Session) error {
	return s.checkSession(session)
}

// Validate validates an access token and returns its session.
func (s *SessionService) Validate(ctx context.Context, token string) (*domain.Session, error) {
	if !sessioncontext.Matches(ctx, token) {
		return nil, domain.ErrSessionNotFound
	}
	session, err := s.repo.GetByTokenHash(ctx, hashToken(token))
	if err != nil {
		return nil, fmt.Errorf("session validate: %w", err)
	}
	if err := s.checkSession(session); err != nil {
		return nil, err
	}
	return session, nil
}

// ValidateWithUser is Validate plus the session's owning user, resolved in one
// query rather than two. It is what AuthMiddleware uses: that path needs both
// on every authenticated request, and the user is always the one the session
// points at.
//
// A session with no matching user row comes back as ErrSessionNotFound — the
// join is inner, so an orphaned session is indistinguishable from a missing
// one, and both are authentication failures.
func (s *SessionService) ValidateWithUser(ctx context.Context, token string) (*domain.Session, *domain.User, error) {
	if !sessioncontext.Matches(ctx, token) {
		return nil, nil, domain.ErrSessionNotFound
	}
	session, user, err := s.repo.GetByTokenHashWithUser(ctx, hashToken(token))
	if err != nil {
		return nil, nil, fmt.Errorf("session validate: %w", err)
	}
	if err := s.checkSession(session); err != nil {
		return nil, nil, err
	}
	return session, user, nil
}

// Touch updates a session's activity time when needed.
func (s *SessionService) Touch(ctx context.Context, input api.TouchSessionInput) error {
	if s.config.TouchDebounce > 0 && time.Since(input.LastActiveAt) < s.config.TouchDebounce {
		return nil
	}
	return s.repo.UpdateLastActiveAt(ctx, hashToken(input.Token))
}

// Revoke revokes a session by access token.
func (s *SessionService) Revoke(ctx context.Context, token string) error {
	if err := s.repo.Delete(ctx, hashToken(token)); err != nil {
		return fmt.Errorf("session revoke: %w", err)
	}
	return nil
}

// RevokeByID revokes a session by ID.
func (s *SessionService) RevokeByID(ctx context.Context, id string) error {
	if err := s.repo.DeleteByID(ctx, id); err != nil {
		return fmt.Errorf("session revoke by id: %w", err)
	}
	return nil
}

// RevokeByIDForUser revokes one of a user's sessions by ID.
func (s *SessionService) RevokeByIDForUser(ctx context.Context, input api.RevokeSessionForUserInput) (bool, error) {
	var revoked bool
	err := s.withTx(ctx, func(txCtx context.Context) error {
		ok, err := s.repo.RevokeByIDForUser(txCtx, input.SessionID, input.UserID)
		if err != nil {
			return fmt.Errorf("session revoke by id: %w", err)
		}
		revoked = ok
		if !revoked || s.audit == nil {
			return nil
		}
		// Only publish when the session actually belonged to the caller:
		// a failed cross-user revoke is a no-op, not a security event, and
		// auditing it would let a caller flood the log with probes.
		return s.audit.Record(txCtx, audit.NewSessionEvent(audit.EventSessionRevoked, input.UserID, input.SessionID, nil, ""))
	})
	if err != nil {
		return false, err
	}
	return revoked, nil
}

// RevokeManyForUser revokes multiple sessions for a user.
func (s *SessionService) RevokeManyForUser(ctx context.Context, input api.RevokeSessionsForUserInput) (int, error) {
	if err := ValidateSessionRevocation(input.SessionIDs); err != nil {
		return 0, err
	}
	var revoked int
	err := s.withTx(ctx, func(txCtx context.Context) error {
		n, err := s.repo.RevokeManyForUser(txCtx, input.SessionIDs, input.UserID)
		if err != nil {
			return fmt.Errorf("session revoke many: %w", err)
		}
		revoked = n
		if revoked == 0 || s.audit == nil {
			return nil
		}
		// One event for the batch, with the revoked count in metadata —
		// mirroring session.revoked_all, which also publishes a single
		// event for an unbounded set of sessions.
		return s.audit.Record(txCtx, audit.NewEvent(audit.EventSessionRevoked,
			audit.WithActor(input.UserID), audit.WithMetadata("sessionCount", revoked)))
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

// RevokeAll revokes every session for a user.
func (s *SessionService) RevokeAll(ctx context.Context, userID string) error {
	return s.withTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.DeleteAllForUser(txCtx, userID); err != nil {
			return fmt.Errorf("session revoke all: %w", err)
		}
		if s.audit != nil {
			if err := s.audit.Record(txCtx, audit.NewSessionEvent(audit.EventSessionRevokedAll, userID, "", nil, "")); err != nil {
				return err
			}
		}
		return nil
	})
}

// RevokeAllExcept revokes every user session except one.
//
// It records session.revoked_all like RevokeAll, in the same transaction:
// "sign out my other devices" is what a user does after a suspected
// compromise, so it is the record an investigation looks for. The kept
// session is named in metadata rather than as the event's session, which
// for session events is the one revoked.
func (s *SessionService) RevokeAllExcept(ctx context.Context, input api.RevokeAllSessionsExceptInput) error {
	return s.withTx(ctx, func(txCtx context.Context) error {
		if err := s.repo.DeleteAllForUserExcept(txCtx, input.UserID, input.ExceptSessionID); err != nil {
			return fmt.Errorf("session revoke all except: %w", err)
		}
		if s.audit == nil {
			return nil
		}
		event := audit.NewSessionEvent(audit.EventSessionRevokedAll, input.UserID, "", nil, "")
		event.Metadata = map[string]any{"exceptSessionId": input.ExceptSessionID}
		return s.audit.Record(txCtx, event)
	})
}

// List returns a page of sessions for a user.
func (s *SessionService) List(ctx context.Context, input api.ListSessionsInput) ([]domain.Session, int, error) {
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, 0, err
	}
	return s.repo.ListByUserID(ctx, input.UserID, input.Offset, limit)
}

// ListAll returns all active sessions for a user.
func (s *SessionService) ListAll(ctx context.Context, userID string) ([]domain.Session, error) {
	return s.repo.ListAllByUserID(ctx, userID)
}

// IsSessionError reports whether an error is a session lookup failure.
func IsSessionError(err error) bool {
	return errors.Is(err, domain.ErrSessionNotFound) || errors.Is(err, domain.ErrSessionExpired)
}

// checkUserAccess is separate from session identity validation: an unverified
// owner retains enough identity to complete verification and log out.
func (s *SessionService) checkUserAccess(user *domain.User) error {
	if user == nil {
		return domain.ErrCredentialsInvalid
	}
	if user.IsBanned {
		return domain.ErrUserBanned
	}
	if s.config.RequireEmailVerification && !user.IsVerified {
		return domain.ErrEmailNotVerified
	}
	return nil
}
