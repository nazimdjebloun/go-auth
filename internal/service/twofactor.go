package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/otp"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// Three counters live in this file. Every name carries its scope, deliberately:
// they are identical in shape — each is "a count compared against a ceiling" —
// and one word apart in a diff, which is how an account-scoped notify threshold
// gets confused for a lineage-scoped blocking cap in a hotfix.
//
//	maxAttemptsPerChallenge      5       one challenge lineage   BLOCKS further guesses on that lineage
//	maxCodeRefreshesPerChallenge 3       one challenge lineage   BLOCKS further resends on that lineage
//	notifyThresholdPerAccount    20/hour the whole account       BLOCKS NOTHING — sends one email
//
// The first two are per-lineage and blocking. The third is per-account and must
// never block. Do not tune them as a group.
const (
	maxAttemptsPerChallenge      = 5
	maxCodeRefreshesPerChallenge = 3
	notifyThresholdPerAccount    = 20
	notifyWindowPerAccount       = time.Hour

	twoFactorCodeLength = 6
)

// TwoFactorService owns email-based second-factor login.
//
// The per-lineage attempt cap here is a per-browser control: a new browser means
// a new login, a new challenge id, and a fresh counter. Its job is bounding
// honest-mistake loops and making each fresh guess budget cost a full login
// round-trip. It is NOT the brute-force control — per-IP rate limiting is, with
// the residual distributed case accepted and documented in
// https://go-auth.nimirixlabs.com/docs/security.
type TwoFactorService struct {
	settingsSessions storage.SessionIdentityReader
	users            storage.UserRepository
	sessions         storage.SessionRevoker // DeleteAllForUserExcept (Enable/Disable revoke other sessions)
	tokens           storage.TokenRepository
	hasher           port.Hasher
	mailer           port.Mailer
	templates        port.TemplateProvider
	// store backs the account-scoped notify counter only. Auth.New hands it
	// a dedicated non-evicting store, never the rate limiter's: an evicted
	// counter here is a suspicious-activity email that silently never sends.
	store      ratelimit.Store
	config     Config
	log        *slog.Logger
	audit      AuditPublisher
	sessionSvc *SessionService
	txManager  storage.TxManager
	now        func() time.Time
}

// NewTwoFactorService returns a two-factor service.
// It panics if txManager is nil, including a typed nil.
func NewTwoFactorService(
	txManager storage.TxManager,
	users storage.UserRepository,
	sessions storage.SessionRevoker,
	tokens storage.TokenRepository,
	hasher port.Hasher,
	mailer port.Mailer,
	store ratelimit.Store,
	config Config,
	sessionSvc *SessionService,
) *TwoFactorService {
	requireTxManager(txManager)
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &TwoFactorService{
		txManager:  txManager,
		users:      users,
		sessions:   sessions,
		tokens:     tokens,
		hasher:     hasher,
		mailer:     mailer,
		templates:  resolveTemplates(config.TemplateProvider, config.URLValidator),
		store:      store,
		config:     config,
		log:        logger,
		audit:      config.Audit,
		sessionSvc: sessionSvc,
		now:        time.Now,
	}
}

// CookieName returns the two-factor challenge cookie name.
// CookieName, CookieTTL, and BindingDisabled expose just the pieces of Config
// the HTTP layer needs to set/clear the challenge binding cookie, without
// handing it the whole (unexported-field) Config.
func (s *TwoFactorService) CookieName() string { return s.config.TwoFactorChallengeCookieName }

// CookieTTL returns the two-factor challenge lifetime.
func (s *TwoFactorService) CookieTTL() time.Duration { return s.config.TwoFactorCodeTTL }

// BindingDisabled reports whether challenge binding is disabled.
func (s *TwoFactorService) BindingDisabled() bool { return s.config.DisableTwoFactorChallengeBinding }

// Enforce reports whether a user must clear a second factor to get a session.
//
// Admin accounts require it by default regardless of the login endpoint.
func (s *TwoFactorService) Enforce(u *domain.User) bool {
	if u == nil {
		return false
	}
	return s.config.RequireEmail2FA || u.TwoFactorEnabled ||
		(u.Role == domain.RoleAdmin && !s.config.DisableAdminTwoFactor)
}

// EnforceContext resolves the current protected admin role when app authorization is on.
func (s *TwoFactorService) EnforceContext(ctx context.Context, u *domain.User) (bool, error) {
	if s.config.AppPermissions == nil {
		return s.Enforce(u), nil
	}
	if u == nil {
		return false, nil
	}
	admin, err := appProtectedIdentity(ctx, s.config.AppPermissions, u)
	if err != nil {
		return false, err
	}
	return s.config.RequireEmail2FA || u.TwoFactorEnabled || (admin && !s.config.DisableAdminTwoFactor), nil
}

// ─── Challenge ──────────────────────────────────────────────

func (s *TwoFactorService) withTx(ctx context.Context, fn func(context.Context) error) error {
	return s.txManager.WithTx(ctx, fn)
}

// Challenge returns a pending 2FA challenge for the user, mailing a code only
// when it has to.
//
// It never refuses. A capped lineage is replaced, not enforced against: the
// attempt cap bounds one lineage, it does not lock the account. An earlier
// design had this refuse until the lineage expired, on the theory that minting
// freely let an attacker with the password buy 5 guesses per login — but
// /auth/2fa/verify's own rate limit binds first, so single-IP throughput is
// 5 guesses/min either way, and the refusal only added an account-level denial
// vector. Do not reintroduce it.
func (s *TwoFactorService) Challenge(ctx context.Context, userID string) (*api.ChallengeResult, error) {
	return s.challenge(ctx, userID, nil, "")
}

// challengeWithPassword binds first-factor authorization to the exact password
// verified by authenticate, even if a reset commits before this call starts.
func (s *TwoFactorService) challengeWithPassword(ctx context.Context, expected *domain.User) (*api.ChallengeResult, error) {
	return s.challenge(ctx, expected.ID, expected, hashToken("password"))
}

func (s *TwoFactorService) challengeWithOAuth(ctx context.Context, userID string) (*api.ChallengeResult, error) {
	return s.challenge(ctx, userID, nil, hashToken("oauth"))
}

func (s *TwoFactorService) challenge(ctx context.Context, userID string, expected *domain.User, methodHash string) (*api.ChallengeResult, error) {
	ctx = sessioncontext.With(ctx, sessioncontext.Current(ctx))
	var user *domain.User
	var token *domain.VerificationToken
	var result *api.ChallengeResult
	var raw string
	err := s.withTx(ctx, func(txCtx context.Context) error {
		var err error
		if expected != nil {
			user, err = lockPasswordIdentity(txCtx, s.users, expected)
		} else {
			user, err = s.users.GetByIDForUpdate(txCtx, userID)
		}
		if err != nil {
			return err
		}
		if user == nil {
			return domain.ErrUserNotFound
		}
		if user.IsBanned {
			return domain.ErrUserBanned
		}
		existing, err := s.tokens.GetLastTwoFactor(txCtx, userID, sessioncontext.Current(ctx) == sessioncontext.Admin)
		if err != nil {
			return err
		}
		if existing != nil && existing.ContextHash == methodHash && sessioncontext.Of(existing.TokenHash) == sessioncontext.Current(ctx) && existing.UsedAt == nil &&
			s.now().UTC().Before(existing.ExpiresAt) &&
			existing.Attempts < maxAttemptsPerChallenge &&
			existing.ResendCount < maxCodeRefreshesPerChallenge &&
			!stalePepper(existing.CreatedAt, s.config.SecretRotatedAt) {
			result = &api.ChallengeResult{
				ID: existing.ID, Sent: false, ExpiresAt: existing.ExpiresAt,
				BindingToken: s.bindingToken(existing.ID),
			}
			return nil
		}
		if err := s.tokens.DeleteUnusedTwoFactor(txCtx, userID, sessioncontext.Current(ctx) == sessioncontext.Admin); err != nil {
			return err
		}
		token, raw, err = s.prepareIssue(txCtx, user, methodHash)
		return err
	})
	if err != nil {
		if _, ok := errors.AsType[*domain.AuthError](err); ok {
			return nil, err
		}
		s.log.Error("failed to prepare 2fa challenge", "err", err, "user_id", userID)
		return nil, domain.ErrInternal
	}
	if result != nil {
		return result, nil
	}

	// SMTP runs after commit, so delivery never holds a credential row lock.
	// A concurrent reset deletes this unused row; delivery cannot recreate it.
	if err := s.send(ctx, user, raw); err != nil {
		if _, cleanupErr := s.tokens.MarkUsedIfUnused(ctx, token.ID); cleanupErr != nil {
			s.log.Error("failed to invalidate undelivered 2fa token", "err", cleanupErr, "token_id", token.ID)
		}
		return nil, err
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.NewTwoFactorCodeSentEvent(user.ID)); err != nil {
			return nil, err
		}
	}
	return &api.ChallengeResult{
		ID: token.ID, Sent: true, ExpiresAt: token.ExpiresAt,
		BindingToken: s.bindingToken(token.ID),
	}, nil
}

// prepareIssue creates only the challenge credential, inside its caller's
// transaction. Delivery is separated to keep external I/O outside row locks.
func (s *TwoFactorService) prepareIssue(ctx context.Context, user *domain.User, methodHash string) (*domain.VerificationToken, string, error) {
	if s.mailer == nil {
		return nil, "", domain.ErrEmailNotConfigured
	}
	raw, err := otp.GenerateNumeric(twoFactorCodeLength)
	if err != nil {
		return nil, "", err
	}
	if len(s.config.OTPPepper) == 0 {
		return nil, "", errors.New("2fa issue requires an OTP pepper")
	}
	now := s.now().UTC()
	id := generateID()
	token := &domain.VerificationToken{
		ID: id, UserID: &user.ID, Email: user.Email, ContextHash: methodHash,
		TokenHash: sessioncontext.Bind(sessioncontext.Current(ctx), s.config.hashChallengeCode(id, raw)), Type: domain.TokenTwoFactor,
		ExpiresAt: now.Add(s.config.TwoFactorCodeTTL), CreatedAt: now,
	}
	if err := s.tokens.Create(ctx, token); err != nil {
		return nil, "", err
	}
	return token, raw, nil
}

func (s *TwoFactorService) send(ctx context.Context, user *domain.User, code string) error {
	if s.mailer == nil {
		return domain.ErrEmailNotConfigured
	}
	tplData := port.TwoFactorData{
		AppName:   s.config.AppName,
		Code:      code,
		ExpiresIn: s.config.TwoFactorCodeTTL,
	}
	result, err := s.templates.Render(tplData)
	if err != nil {
		s.log.Error("failed to render 2fa email template", "err", err, "user_id", user.ID)
		return domain.ErrInternal
	}
	if err := s.mailer.Send(ctx, newMessage(user.Email, result, tplData)); err != nil {
		s.log.Error("failed to send 2fa email", "err", err, "user_id", user.ID)
		return domain.ErrEmailFailed.WithMessage("Failed to send two-factor code")
	}
	return nil
}

// ─── Challenge binding ──────────────────────────────────────

// bindingToken ties a challenge id to the client that started it. The handler
// sets it as a cookie; Verify and Resend require it back. Without it a
// challenge id that leaks into a log line or a proxy is a usable half of the
// credential on its own.
//
// Empty when binding is disabled, or when no key was derived — the latter
// fails closed at check time rather than signing with an empty key.
func (s *TwoFactorService) bindingToken(challengeID string) string {
	if s.config.DisableTwoFactorChallengeBinding || len(s.config.TwoFactorBindingKey) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, s.config.TwoFactorBindingKey)
	mac.Write([]byte(challengeID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// checkBinding reports whether the supplied token matches the challenge.
// Fails closed on a missing secret; skipped entirely only when the consumer
// explicitly disabled binding.
func (s *TwoFactorService) checkBinding(challengeID, supplied string) bool {
	if s.config.DisableTwoFactorChallengeBinding {
		return true
	}
	if len(s.config.TwoFactorBindingKey) == 0 {
		s.log.Error("2fa challenge binding enabled but no binding key derived — refusing")
		return false
	}
	want := s.bindingToken(challengeID)
	if subtle.ConstantTimeCompare([]byte(want), []byte(supplied)) == 1 {
		return true
	}
	// During a planned secret rotation, a challenge bound before it still
	// verifies with the previous key.
	if len(s.config.PreviousTwoFactorBindingKey) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, s.config.PreviousTwoFactorBindingKey)
	mac.Write([]byte(challengeID))
	previous := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(previous), []byte(supplied)) == 1
}

// ─── Verify ─────────────────────────────────────────────────

// Verify exchanges a challenge id and code for a session.
//
// The cap is enforced by the guarded writes, not by a pre-read: a read-then-
// branch would let a concurrent burst all observe the same pre-increment count
// and all pass the check before any write landed. One consequence is that a
// correct code arriving on an already-capped lineage is rejected too.
func (s *TwoFactorService) Verify(ctx context.Context, input api.VerifyTwoFactorInput) (*api.VerifyTwoFactorResult, error) {
	if !s.checkBinding(input.ChallengeID, input.BindingToken) {
		return nil, domain.ErrCodeInvalid
	}

	token, err := s.tokens.GetByID(ctx, input.ChallengeID)
	if err != nil {
		return nil, fmt.Errorf("verify: lookup: %w", err)
	}
	if token == nil || token.Type != domain.TokenTwoFactor || token.UserID == nil {
		return nil, domain.ErrCodeInvalid
	}
	if err := s.checkChallengeMethod(token); err != nil {
		return nil, err
	}
	if !sessioncontext.Matches(ctx, token.TokenHash) {
		return nil, domain.ErrCodeInvalid
	}
	ctx = sessioncontext.With(ctx, sessioncontext.Of(token.TokenHash))
	snapshot := *token
	token = &snapshot
	if token.UsedAt != nil {
		return nil, domain.ErrCodeUsed
	}
	if s.now().UTC().After(token.ExpiresAt) {
		return nil, domain.ErrCodeExpired
	}

	// The 6-digit code is low-entropy (~20 bits): the stored value is
	// HMAC-SHA256(OTPPepper, code), compared here in app code with hmac.Equal
	// (see verifyOTP) — never a SQL `=` lookup, never bcrypt. The row is
	// already fetched by challenge ID above, so the per-lineage attempt cap
	// below still applies to every guess.
	if !s.config.verifyChallengeCode(token.ID, input.Code, strings.TrimPrefix(token.TokenHash, "ga-admin.")) {
		// A code from before a secret rotation that no known pepper verifies
		// was hashed under a retired one: answer expired (resend, don't
		// retry) without burning attempt budget, since the user did nothing
		// wrong.
		if stalePepper(token.CreatedAt, s.config.SecretRotatedAt) {
			return nil, domain.ErrCodeExpired
		}
		// A false return means the cap was already reached, by an earlier
		// guess or a concurrent one. Either way the caller learns only
		// "invalid" — the distinction is not theirs to see.
		if _, err := s.tokens.IncrementAttempts(ctx, token.ID, maxAttemptsPerChallenge); err != nil {
			s.log.Error("failed to record 2fa attempt", "err", err, "token_id", token.ID)
		}
		s.recordFailure(ctx, *token.UserID, token.Email, input.IP, input.UserAgent)
		return nil, domain.ErrCodeInvalid
	}

	// Correct code, but claim the lineage under the same cap: a concurrent
	// wrong guess may have tripped it between the comparison above and here.
	var user *domain.User
	var sessResult *api.SessionResult
	err = s.withTx(ctx, func(txCtx context.Context) error {
		var err error
		// Password replacement locks this row before revoking challenges and
		// sessions. Claim and issuance must remain within this lock's lifetime.
		user, err = s.users.GetByIDForUpdate(txCtx, *token.UserID)
		if err != nil {
			return err
		}
		if user == nil {
			return domain.ErrUserNotFound
		}
		if user.IsBanned {
			return domain.ErrUserBanned
		}
		if s.config.RequireEmailVerification && !user.IsVerified {
			return domain.ErrEmailNotVerified
		}
		ok, err := s.tokens.ConsumeIfValidUnderCap(txCtx, storage.ConsumeTokenInput{
			ID: token.ID, TokenHash: token.TokenHash, UserID: *token.UserID,
			Type: domain.TokenTwoFactor, UsedAt: s.now().UTC(),
		}, maxAttemptsPerChallenge)
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrCodeInvalid
		}
		sessResult, err = s.sessionSvc.create(txCtx, user.ID, input.IP, input.UserAgent, true)
		if err != nil {
			return err
		}
		if err := s.users.UpdateLastLoginAt(txCtx, user.ID, s.now().UTC()); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, audit.NewTwoFactorVerifiedEvent(user.ID, sessResult.Session.ID, net.ParseIP(input.IP), input.UserAgent))
		}
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[*domain.AuthError](err); ok {
			return nil, err
		}
		s.log.Error("failed to complete 2fa verification", "err", err, "token_id", token.ID)
		return nil, domain.ErrInternal
	}

	return &api.VerifyTwoFactorResult{
		User:         user,
		Session:      sessResult.Session,
		SessionToken: sessResult.SessionToken,
		RefreshToken: sessResult.RefreshToken,
	}, nil
}

// recordFailure publishes the per-attempt audit event and advances the
// account-scoped notify counter.
//
// The counter never blocks. A fixed-threshold blocking counter would not raise
// attacker cost meaningfully — the threshold is trivially reached by anyone
// already scripting this — while handing a cheaper win to a different attacker,
// one who only wants the owner locked out. Tripping a threshold is always
// easier than beating one. Notifying the owner so a known-compromised password
// gets rotated is the outcome that actually matters here.
func (s *TwoFactorService) recordFailure(ctx context.Context, userID, email, ip, userAgent string) {
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.NewTwoFactorFailedEvent(userID, net.ParseIP(ip), userAgent)); err != nil {
			s.log.ErrorContext(ctx, "2fa failure audit record failed under fail-closed",
				"marker", "audit_record_blocked", "user_id", userID, "error", err)
		}
	}
	if s.store == nil {
		return
	}

	// Requests is threshold-1 because Allow permits exactly Requests calls
	// per window: the call that comes back disallowed is the threshold-th
	// failure, which is the one worth telling the account owner about.
	failures := ratelimit.Rate{Requests: notifyThresholdPerAccount - 1, Window: notifyWindowPerAccount}
	res, err := s.store.Allow(ctx, "2fa:fail:"+userID, failures)
	if err != nil {
		// Notification is best-effort: it must never fail a login attempt.
		s.log.Error("failed to record 2fa failure count", "err", err, "user_id", userID)
		return
	}
	if res.Allowed {
		return // still under the threshold
	}

	// Fire once per window, on the crossing — but latch it on a second
	// counter rather than testing the first for equality with the threshold.
	// "count == 20" only fires if the counter is observed at exactly 20, so a
	// single lost increment (a store error swallowed above, a Reset, an
	// eviction in a store that has one) skips the value and suppresses the
	// alert for the rest of the window. A 1-per-window counter can't miss:
	// it advances only when a notification actually goes out.
	latch := ratelimit.Rate{Requests: 1, Window: notifyWindowPerAccount}
	first, err := s.store.Allow(ctx, "2fa:notified:"+userID, latch)
	if err != nil {
		s.log.Error("failed to record 2fa notification latch", "err", err, "user_id", userID)
		return
	}
	if !first.Allowed {
		return // already notified this account within the window
	}

	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.NewTwoFactorSuspiciousEvent(userID, net.ParseIP(ip), userAgent)); err != nil {
			s.log.ErrorContext(ctx, "2fa suspicious audit record failed under fail-closed",
				"marker", "audit_record_blocked", "user_id", userID, "error", err)
		}
	}
	s.notifySuspicious(ctx, email, notifyThresholdPerAccount)
}

func (s *TwoFactorService) notifySuspicious(ctx context.Context, email string, count int) {
	if s.mailer == nil {
		return
	}
	tplData := port.TwoFactorSuspiciousData{
		AppName:          s.config.AppName,
		AttemptCount:     count,
		ResetPasswordURL: s.config.BaseURL + "/forgot-password",
	}
	result, err := s.templates.Render(tplData)
	if err != nil {
		s.log.Error("failed to render 2fa suspicious-activity email", "err", err)
		return
	}
	if err := s.mailer.Send(ctx, newMessage(email, result, tplData)); err != nil {
		s.log.Error("failed to send 2fa suspicious-activity email", "err", err)
	}
}

// ─── Resend ─────────────────────────────────────────────────

// Resend refreshes the code on the same challenge row.
//
// Updating in place rather than issuing a new row is what makes the attempt cap
// mean anything: attempts live on that row and are never reset, so once the cap
// is reached the same guard that blocks Verify also blocks further resends.
// The separate resend ceiling bounds how many times one lineage's code can be
// refreshed, which also stops this being an email-bombing amplifier.
func (s *TwoFactorService) Resend(ctx context.Context, input api.ResendTwoFactorInput) (*api.ChallengeResult, error) {
	if !s.checkBinding(input.ChallengeID, input.BindingToken) {
		return nil, domain.ErrChallengeInvalid
	}

	token, err := s.tokens.GetByID(ctx, input.ChallengeID)
	if err != nil {
		return nil, fmt.Errorf("resend: lookup: %w", err)
	}
	if token == nil || token.Type != domain.TokenTwoFactor || token.UserID == nil {
		return nil, domain.ErrChallengeInvalid
	}

	if !sessioncontext.Matches(ctx, token.TokenHash) {
		return nil, domain.ErrChallengeInvalid
	}
	ctx = sessioncontext.With(ctx, sessioncontext.Of(token.TokenHash))

	user, err := s.users.GetByID(ctx, *token.UserID)
	if err != nil {
		return nil, fmt.Errorf("resend: lookup: %w", err)
	}
	if user == nil {
		return nil, domain.ErrChallengeInvalid
	}
	if s.mailer == nil {
		return nil, domain.ErrEmailNotConfigured
	}

	raw, err := otp.GenerateNumeric(twoFactorCodeLength)
	if err != nil {
		s.log.Error("failed to generate 2fa code", "err", err, "user_id", user.ID)
		return nil, domain.ErrInternal
	}

	if len(s.config.OTPPepper) == 0 {
		s.log.Error("2fa resend refused: no OTP pepper derived — refusing")
		return nil, domain.ErrInternal
	}

	expiresAt := s.now().UTC().Add(s.config.TwoFactorCodeTTL)
	ok, err := s.tokens.UpdateForResend(ctx, token.ID, sessioncontext.Bind(sessioncontext.Current(ctx), s.config.hashChallengeCode(token.ID, raw)), expiresAt,
		s.now().UTC(), maxCodeRefreshesPerChallenge, maxAttemptsPerChallenge)
	if err != nil {
		s.log.Error("failed to refresh 2fa token", "err", err, "token_id", token.ID)
		return nil, domain.ErrInternal
	}
	if !ok {
		// Used, capped, or out of refreshes. Starting over works — Challenge
		// mints a fresh lineage — so say so rather than leaving them stuck.
		return nil, domain.ErrCodeExpired
	}

	// No cleanup on failure here, unlike issue: this row carries the lineage's
	// attempts, and deleting it would hand back a fresh guess budget to anyone
	// who can make a send fail. The undelivered code is recoverable anyway —
	// retrying Resend re-mints on the same row while refreshes remain — which
	// is exactly what a fresh mint is not.
	if aerr := s.send(ctx, user, raw); aerr != nil {
		return nil, aerr
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.NewTwoFactorCodeSentEvent(user.ID)); err != nil {
			return nil, err
		}
	}

	// The challenge id is unchanged across a resend, so the binding still holds.
	return &api.ChallengeResult{
		ID:           token.ID,
		Sent:         true,
		ExpiresAt:    expiresAt,
		BindingToken: s.bindingToken(token.ID),
	}, nil
}

// ─── Enable / Disable ───────────────────────────────────────

// Enable turns on per-user 2FA after re-checking the password.
//
// keepOtherSessions is spelled to make the zero value the safe one: an omitted
// JSON bool decodes to false, so "revokeOtherSessions" documented as defaulting
// to true would in fact default to false and silently skip revocation for every
// client that didn't send it.
func (s *TwoFactorService) Enable(ctx context.Context, input api.EnableTwoFactorInput) error {
	return s.settingsTransaction(ctx, func(txCtx context.Context) error {
		user, err := s.authorizeSettingChange(txCtx, input.UserID, input.Password, input.ChallengeID, input.Code, input.CallerSessionID, domain.TokenTwoFactorEnable)
		if err != nil {
			return err
		}
		if user.TwoFactorEnabled {
			return nil
		}
		if err := s.users.SetTwoFactorEnabled(txCtx, user.ID, true, s.now().UTC()); err != nil {
			return err
		}
		if s.config.EmailChanges != nil {
			if err := s.config.EmailChanges.CancelForUser(txCtx, user.ID); err != nil {
				return err
			}
		}
		if !input.KeepOtherSessions && input.CallerSessionID != "" {
			if err := s.sessions.DeleteAllForUserExcept(txCtx, user.ID, input.CallerSessionID); err != nil {
				return err
			}
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, audit.NewTwoFactorEnabledEvent(user.ID))
		}
		return nil
	})
}

// Disable changes only the personal preference, never a mandatory requirement.
func (s *TwoFactorService) Disable(ctx context.Context, input api.DisableTwoFactorInput) error {
	return s.settingsTransaction(ctx, func(txCtx context.Context) error {
		user, err := s.authorizeSettingChange(txCtx, input.UserID, input.Password, input.ChallengeID, input.Code, input.CallerSessionID, domain.TokenTwoFactorDisable)
		if err != nil {
			return err
		}
		if !user.TwoFactorEnabled {
			return nil
		}
		if err := s.users.SetTwoFactorEnabled(txCtx, user.ID, false, s.now().UTC()); err != nil {
			return err
		}
		if s.config.EmailChanges != nil {
			if err := s.config.EmailChanges.CancelForUser(txCtx, user.ID); err != nil {
				return err
			}
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, audit.NewTwoFactorDisabledEvent(user.ID))
		}
		return nil
	})
}

// authorizeChange gates both Enable and Disable: mandatory 2FA cannot be
// toggled at all, and either direction needs the password re-checked. The
// password check is what stops an OAuth-authenticated session — which never
// passed a second factor — from switching 2FA off.
func (s *TwoFactorService) authorizeChange(ctx context.Context, userID, password string) (*domain.User, error) {
	if s.config.PasswordAuthenticationDisabled {
		return nil, domain.ErrSignInMethodDisabled
	}
	if s.config.RequireEmail2FA {
		return nil, domain.ErrTwoFactorAlreadyEnforced
	}
	user, err := s.users.GetByIDForUpdate(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("authorize change: lookup: %w", err)
	}
	if user == nil {
		return nil, domain.ErrUserNotFound
	}
	if user.IsBanned {
		return nil, domain.ErrUserBanned
	}
	if s.config.RequireEmailVerification && !user.IsVerified {
		return nil, domain.ErrEmailNotVerified
	}
	if !user.HasPassword() {
		return nil, domain.ErrPasswordNotSet.WithMessage("Set a password before changing two-factor settings")
	}
	if password == "" {
		return nil, domain.ErrPasswordRequired.WithMessage("Password is required to change two-factor settings")
	}
	// password_invalid, not credentials_invalid: the caller is signed in, and
	// a 401 would tell a client its session ended.
	if err := comparePassword(s.hasher, password, *user.PasswordHash, user.PasswordPepperVersion); err != nil {
		return nil, passwordCompareError(err, domain.ErrPasswordInvalid)
	}
	return user, nil
}

// Known first-factor flows must still be enabled when their second factor completes.
// Empty context belongs to legacy challenges or trusted programmatic callers.
func (s *TwoFactorService) checkChallengeMethod(token *domain.VerificationToken) error {
	if (token.ContextHash == hashToken("password") && s.config.PasswordAuthenticationDisabled) || (token.ContextHash == hashToken("oauth") && s.config.OAuthAuthenticationDisabled) {
		return domain.ErrSignInMethodDisabled
	}
	return nil
}
