package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/hasher/registry"
	"github.com/nazimdjebloun/go-auth/internal/otp"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
)

const deleteAccountCodeTTL = 10 * time.Minute

// AuthService provides registration and authentication operations.
type AuthService struct {
	accountSessions storage.SessionIdentityReader

	users     storage.UserRepository
	sessions  storage.SessionRevoker // only DeleteAllForUser (account deletion)
	tokens    storage.TokenRepository
	hasher    port.Hasher
	gen       storage.TokenGenerator
	mailer    port.Mailer
	templates port.TemplateProvider
	config    Config
	log       *slog.Logger
	audit     AuditPublisher

	sessionSvc   *SessionService
	verifySvc    *VerificationService
	twoFactorSvc *TwoFactorService

	// deletion carries the transactional account-deletion invariants. It is
	// attached by the library's wiring; see AccountDeletion for why it can
	// legitimately be nil (mock-built services).
	deletion *AccountDeletion

	// txManager commits authentication/session mutations and their audit
	// records together (record-iff-commit). Required at construction.
	txManager storage.TxManager
}

func (s *AuthService) withTx(ctx context.Context, fn func(context.Context) error) error {
	return s.txManager.WithTx(ctx, fn)
}

// AttachAccountDeletion wires the shared transactional account-deletion
// coordinator into this service. Called by the library's own construction;
// safe to call once, before the service handles requests.
func (s *AuthService) AttachAccountDeletion(d *AccountDeletion) {
	s.deletion = d
}

// Config configures AuthService.
type Config struct {
	CommonConfig
	AppPermissions *AppPermissionsService
	EmailChanges   storage.EmailChangeInvalidator

	InviteOnly                 bool
	EmailPassword              bool
	OAuth                      bool
	InviteSignup               bool
	RequireEmailVerification   bool
	InviteTTL                  time.Duration
	VerificationCodeTTL        time.Duration
	VerificationResendInterval time.Duration
	PasswordPolicy             domain.PasswordPolicy
	TemplateProvider           port.TemplateProvider
	URLValidator               *port.URLValidator

	RequireEmail2FA         bool
	DefaultTwoFactorEnabled bool
	TwoFactorCodeTTL        time.Duration

	// DisableAdminTwoFactor opts out of the default admin-account requirement.
	// Global and per-user requirements still apply.
	DisableAdminTwoFactor bool

	// TwoFactorBindingKey signs 2FA challenge binding tokens. It is a
	// purpose-derived subkey from internal/keyring, never the raw app secret:
	// the keyring exists so each consumer of the secret gets its own key under
	// a versioned info string, the way CSRF signing already does. Empty means
	// no key was derived, and the signer fails closed rather than signing with
	// nothing.
	TwoFactorBindingKey []byte
	// PreviousTwoFactorBindingKey is the binding key of the previous secret
	// during a planned rotation; bindings it signed still verify. Nil otherwise.
	PreviousTwoFactorBindingKey []byte

	DisableTwoFactorChallengeBinding bool
	TwoFactorChallengeCookieName     string

	// OTPPepper peppers every low-entropy code/OTP (6-digit 2FA codes,
	// 8-char verification / set-password / delete-account codes) via
	// HMAC-SHA256 before storage. It is keyring's OTPPepper subkey
	// ("goauth-otp-pepper-v1") — a distinct purpose string from
	// TwoFactorBindingKey and from any password pepper, never the raw app
	// secret. Empty fails closed at verify/store time. High-entropy tokens
	// (session, reset, invite, OAuth state) do not use it; see token.go.
	OTPPepper []byte
	// PreviousOTPPepper is the OTP pepper of the previous secret during a
	// planned rotation: codes stored under it still verify (see verifyCode),
	// while new codes use OTPPepper. Nil otherwise.
	PreviousOTPPepper []byte

	// SecretRotatedAt is when the current application secret became live,
	// operator-set via Secret.RotatedAt to the same UTC value on every
	// instance. A code that verifies under neither pepper and was issued before
	// it was hashed under a retired pepper, so verifiers answer expired-style
	// (resend, don't retry) without burning attempt budget — see stalePepper.
	// Zero (never configured) disables that classification. It must be
	// operator-set rather than boot-stamped so instances behind a load
	// balancer agree.
	SecretRotatedAt time.Time
}

// AuditPublisher records audit events.
type AuditPublisher interface {
	// Record writes the event durably: the audit record joins the caller's
	// transaction (record-iff-commit) and, when external delivery sinks are
	// configured, so does the delivery obligation. A non-nil error means the
	// enqueue failure mode is fail-closed and the operation must abort —
	// which, outside a transaction, degrades to fail-open by design.
	Record(ctx context.Context, event audit.Event) error
}

// NewAuthService returns an authentication service.
// It panics if txManager is nil, including a typed nil.
func NewAuthService(
	txManager storage.TxManager,
	users storage.UserRepository,
	sessions storage.SessionRevoker,
	tokens storage.TokenRepository,
	hasher port.Hasher,
	gen storage.TokenGenerator,
	mailer port.Mailer,
	config Config,
	sessionSvc *SessionService,
	verifySvc *VerificationService,
	twoFactorSvc *TwoFactorService,
) *AuthService {
	requireTxManager(txManager)
	config.PasswordPolicy = config.PasswordPolicy.WithDefaults()
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &AuthService{
		txManager:    txManager,
		users:        users,
		sessions:     sessions,
		tokens:       tokens,
		hasher:       hasher,
		gen:          gen,
		mailer:       mailer,
		templates:    resolveTemplates(config.TemplateProvider, config.URLValidator),
		config:       config,
		log:          config.Logger,
		audit:        config.Audit,
		sessionSvc:   sessionSvc,
		verifySvc:    verifySvc,
		twoFactorSvc: twoFactorSvc,
	}
}

// enforceTwoFactor reports whether this login must stop for a second factor.
// Nil-guarded: a consumer wiring AuthService directly without the 2FA service
// gets today's behaviour rather than a panic.
func (s *AuthService) enforceTwoFactor(ctx context.Context, user *domain.User) (bool, error) {
	if s.twoFactorSvc == nil {
		return false, nil
	}
	return s.twoFactorSvc.EnforceContext(ctx, user)
}

// createAuditedLoginSession commits the new session and the login-success
// record together. SessionService also records session.created using the same
// transaction context, so both records obey record-iff-commit.
func (s *AuthService) createAuditedLoginSession(
	ctx context.Context,
	user *domain.User,
	ip, userAgent string,
	loginEvent func(sessionID string) audit.Event,
) (*api.SessionResult, error) {
	var result *api.SessionResult
	err := s.withTx(ctx, func(txCtx context.Context) error {
		if _, err := lockPasswordIdentity(txCtx, s.users, user); err != nil {
			return err
		}
		created, err := s.sessionSvc.Create(txCtx, api.CreateSessionInput{
			UserID:    user.ID,
			IP:        ip,
			UserAgent: userAgent,
		})
		if err != nil {
			return err
		}
		if s.audit != nil && loginEvent != nil {
			if err := s.audit.Record(txCtx, loginEvent(created.Session.ID)); err != nil {
				return err
			}
		}
		result = created
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Register creates a user account.
func (s *AuthService) Register(ctx context.Context, input api.RegisterInput) (*api.RegisterResult, error) {
	if s.config.PasswordAuthenticationDisabled || !s.config.EmailPassword {
		return nil, domain.ErrSignInMethodDisabled
	}
	if s.config.InviteOnly {
		return nil, domain.ErrForbidden
	}

	email, err := normalizeEmail(input.Email)
	if err != nil {
		return nil, err
	}
	input.Email = email
	if err := s.config.PasswordPolicy.Validate(input.Password); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.Name) == "" {
		return nil, domain.ErrNameRequired
	}
	input.Name = strings.TrimSpace(input.Name)

	existing, err := s.users.GetByEmail(ctx, input.Email)
	if err != nil {
		return nil, fmt.Errorf("register: look up email: %w", err)
	}
	if existing != nil {
		return nil, domain.ErrEmailExists
	}

	hash, pepperVersion, err := hashPassword(s.hasher, input.Password)
	if err != nil {
		s.log.Error("failed to hash password", "err", err)
		return nil, passwordHashError(err)
	}

	now := time.Now().UTC()

	user := &domain.User{
		ID:                    uuid.New().String(),
		Email:                 input.Email,
		PasswordHash:          &hash,
		PasswordPepperVersion: pepperVersion,
		Name:                  input.Name,
		Role:                  domain.RoleUser,
		IsBanned:              false,
		TwoFactorEnabled:      s.config.DefaultTwoFactorEnabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}

	// One transaction for the user row and its audit record: a crash between
	// them would otherwise leave a registered account with no record that it
	// was registered.
	createUser := func(txCtx context.Context) error {
		if err := s.users.Create(txCtx, user); err != nil {
			if errors.Is(err, storage.ErrDuplicateKey) {
				// The GetByEmail check above lost a race — another request
				// created this email between the check and this Create. The
				// unique constraint is the real backstop; this just makes the
				// loser's response match what GetByEmail would have found.
				return domain.ErrEmailExists
			}
			s.log.Error("failed to create user", "err", err, "user_id", user.ID)
			return domain.ErrInternal
		}
		if s.config.AppPermissions != nil {
			if err := s.config.AppPermissions.AssignBaseline(txCtx, user); err != nil {
				return err
			}
		}
		if s.audit != nil {
			if err := s.audit.Record(txCtx, audit.NewUserRegisteredEvent(user.ID, net.ParseIP(input.IP), input.UserAgent)); err != nil {
				return err
			}
		}
		return nil
	}

	if err := s.txManager.WithTx(ctx, createUser); err != nil {
		return nil, err
	}

	s.log.Info("user registered", "user_id", user.ID)

	if s.config.RequireEmailVerification {
		return &api.RegisterResult{
			User:                 user,
			RequiresVerification: true,
			VerificationDelivery: s.verifySvc.pendingDelivery(ctx, user),
		}, nil
	}

	// Registration gates on the global flag only, not on the effective check.
	// With DefaultTwoFactorEnabled the new account already has the flag set,
	// yet still gets a session here — the code would go to the address they
	// just typed in, so it proves nothing at registration time. The gate first
	// applies on their next login. Intentional; do not "fix" to enforceTwoFactor.
	if s.config.RequireEmail2FA && s.twoFactorSvc != nil {
		challenge, aerr := s.twoFactorSvc.challengeWithPassword(ctx, user)
		if aerr != nil {
			return nil, aerr
		}
		return api.NewRegisterResult(api.RegisterResult{
			User:               user,
			RequiresTwoFactor:  true,
			CodeSent:           challenge.Sent,
			TwoFactorChallenge: challenge.ID,
			TwoFactorExpiresAt: challenge.ExpiresAt,
		}, challenge.BindingToken), nil
	}

	sessResult, err := s.createAuditedLoginSession(ctx, user, input.IP, input.UserAgent, nil)
	if err != nil {
		if errors.Is(err, domain.ErrCredentialsInvalid) || errors.Is(err, domain.ErrUserBanned) {
			return nil, err
		}
		s.log.Error("failed to create session", "err", err, "user_id", user.ID)
		return nil, domain.ErrInternal
	}

	return &api.RegisterResult{
		User:         user,
		Session:      sessResult.Session,
		SessionToken: sessResult.SessionToken,
		RefreshToken: sessResult.RefreshToken,
	}, nil
}

// authenticate resolves and validates email/password credentials.
// On success it returns the authenticated user. requiresVerification is true
// when the user must verify their email before a session can be issued.
func (s *AuthService) authenticate(ctx context.Context, input api.LoginInput) (*domain.User, bool, error) {
	if s.config.PasswordAuthenticationDisabled {
		return nil, false, domain.ErrSignInMethodDisabled
	}
	input.Email = strings.TrimSpace(strings.ToLower(input.Email))

	user, err := s.users.GetByEmail(ctx, input.Email)
	if err != nil {
		return nil, false, fmt.Errorf("authenticate: look up email: %w", err)
	}
	if user == nil {
		// Constant-time: a dummy comparison prevents timing-based email
		// enumeration. The registry provides the dummy hash so the burned
		// work matches the configured hasher — a bcrypt dummy under an
		// argon2id deployment would leave the not-found path measurably
		// different from the wrong-password path.
		return nil, false, s.burnDummyPasswordVerification(input.Password)
	}

	if !user.HasPassword() {
		return nil, false, s.burnDummyPasswordVerification(input.Password)
	}
	// Preserve the credential snapshot even with a repository returning shared
	// objects; rehash may update this copy only after a successful CAS.
	snapshot := *user
	user = &snapshot

	err = comparePassword(s.hasher, input.Password, *user.PasswordHash, user.PasswordPepperVersion)
	if err != nil {
		if errors.Is(err, domain.ErrPasswordWorkBusy) {
			return nil, false, domain.ErrPasswordWorkBusy
		}
		// Unknown formats fail closed inside the registry, but the client
		// still gets the same credentials_invalid response as every other
		// failed comparison. Returning a distinct status here would turn a
		// damaged row into an account-enumeration signal.
		if errors.Is(err, registry.ErrUnsupportedHashFormat) {
			s.log.Error("login refused: stored password hash format unrecognized",
				"user_id", user.ID, "hash_prefix", registry.HashFormatPrefix(*user.PasswordHash))
		} else if errors.Is(err, errUnsupportedPepperVersion) {
			s.log.Error("login refused: stored password pepper version unavailable",
				"user_id", user.ID, "pepper_version", *user.PasswordPepperVersion)
		}
		return nil, false, domain.ErrCredentialsInvalid
	}

	if user.IsBanned {
		return nil, false, domain.ErrUserBanned
	}

	if s.config.RequireEmailVerification && !user.IsVerified {
		return user, true, nil
	}

	// Rehash-on-login: the password just verified against an unpeppered
	// legacy row, a legacy algorithm, or stale KDF parameters. Re-hash the
	// just-presented plaintext through the live password pipeline (including
	// the pepper when configured) and current hasher,
	// then persist through one guarded update path. This is the only place a
	// stale hash gets upgraded: no batch migration job, no forced reset. A
	// failure here is logged, never returned — the login itself succeeded,
	// and refusing it over a best-effort upgrade would lock the user out.
	s.rehashIfNeeded(ctx, user, input.Password)

	return user, false, nil
}

// rehashIfNeeded upgrades a verified user's stored hash when its pepper
// version or KDF differs from current. It is
// also the steady-state no-op: current password representation, algorithm,
// and parameters mean no extra hash, no UPDATE, no log noise.
func (s *AuthService) rehashIfNeeded(ctx context.Context, user *domain.User, password string) {
	needsRehash := false
	if pipeline, ok := s.hasher.(versionedPasswordPipeline); ok {
		needsRehash = pipeline.needsRehash(*user.PasswordHash, user.PasswordPepperVersion)
	} else if registry, ok := s.hasher.(rehashRegistry); ok {
		needsRehash = registry.NeedsRehash(*user.PasswordHash)
	}
	if !needsRehash {
		return
	}
	newHash, newPepperVersion, err := hashPassword(s.hasher, password)
	if err != nil {
		if errors.Is(err, domain.ErrPasswordWorkBusy) {
			return
		}
		s.log.Error("rehash-on-login: failed to rehash password", "err", err, "user_id", user.ID)
		return
	}
	updatedAt := time.Now().UTC()
	updated, err := guardedPasswordUpdate(ctx, s.users, user, newHash, newPepperVersion, updatedAt)
	if err != nil {
		s.log.Error("rehash-on-login: failed to persist rehashed password", "err", err, "user_id", user.ID)
		return
	}
	if !updated {
		// A password reset/change won the race after Compare. Never overwrite
		// the newer credential with a hash of the password just presented.
		s.log.Info("rehash-on-login: skipped because password changed concurrently", "user_id", user.ID)
		return
	}
	s.log.Info("rehash-on-login: password upgraded to current hasher", "user_id", user.ID)
}

// burnDummyPasswordVerification is the single timing-equalization path for
// login attempts that have no stored password to verify. It always delegates
// to the live password pipeline and its current-format probe, so bcrypt and
// Argon2id deployments burn their configured KDF rather than a fixed stand-in.
func (s *AuthService) burnDummyPasswordVerification(password string) error {
	err := s.hasher.Compare(password, s.dummyHashForTiming())
	return passwordCompareError(err, domain.ErrCredentialsInvalid)
}

// dummyHashForTiming returns a hash in the current hasher's format for the
// no-stored-password timing comparison. Bare hashers (direct service wiring,
// unit tests) get a bcrypt-shaped constant as before.
func (s *AuthService) dummyHashForTiming() string {
	if pipeline, ok := s.hasher.(versionedPasswordPipeline); ok {
		if h := pipeline.dummyHash(); h != "" {
			return h
		}
	}
	if registry, ok := s.hasher.(interface{ DummyHash() string }); ok {
		if h := registry.DummyHash(); h != "" {
			return h
		}
	}
	// Matches the old constant-time path for direct wiring that passes a
	// bare port.Hasher — same shape bcrypt Compare rejects after full work.
	return "$2a$12$....................................................................................................."
}

// rehashRegistry is the facet registry.Registry implements beyond port.Hasher:
// the needsRehash decision and a current-format dummy for timing work.
// AuthService holds port.Hasher (services must be constructible with any
// hasher), so the upgrade path is an interface assertion rather than a field
// type.
type rehashRegistry interface {
	Hash(password string) (string, error)
	Compare(password, hash string) error
	NeedsRehash(stored string) bool
	DummyHash() string
}

// Login authenticates a user.
func (s *AuthService) Login(ctx context.Context, input api.LoginInput) (*api.LoginResult, error) {
	if sessioncontext.Current(ctx) == sessioncontext.Admin {
		return s.AdminLogin(ctx, input)
	}
	user, requiresVerification, aerr := s.authenticate(ctx, input)
	if aerr != nil {
		s.logLoginFailure("login failed", aerr, input.IP)
		if s.audit != nil {
			// The audit failure must not replace the domain error: a failed
			// login has to answer credentials_invalid, not a 500 about
			// audit storage. This is a non-transactional site, so the
			// record autocommits and fail-closed degrades to fail-open
			// (nothing to roll back) — Record cannot fail here in any mode.
			if err := s.audit.Record(ctx, audit.NewLoginFailedEvent(input.Email, net.ParseIP(input.IP), input.UserAgent)); err != nil {
				s.log.Error("login-failed audit record error", "err", err)
			}
		}
		return nil, aerr
	}
	if requiresVerification {
		return &api.LoginResult{
			User:                 user,
			RequiresVerification: true,
		}, nil
	}

	// Ordering: banned → email-verify → password → 2FA → session.
	required, err := s.enforceTwoFactor(ctx, user)
	if err != nil {
		return nil, err
	}
	if required {
		challenge, aerr := s.twoFactorSvc.challengeWithPassword(ctx, user)
		if aerr != nil {
			return nil, aerr
		}
		return api.NewLoginResult(api.LoginResult{
			User:               user,
			RequiresTwoFactor:  true,
			CodeSent:           challenge.Sent,
			TwoFactorChallenge: challenge.ID,
			TwoFactorExpiresAt: challenge.ExpiresAt,
		}, challenge.BindingToken), nil
	}

	sessResult, err := s.createAuditedLoginSession(ctx, user, input.IP, input.UserAgent, func(sessionID string) audit.Event {
		return audit.NewLoginEvent(user.ID, sessionID, net.ParseIP(input.IP), input.UserAgent, true)
	})
	if err != nil {
		if errors.Is(err, domain.ErrCredentialsInvalid) || errors.Is(err, domain.ErrUserBanned) {
			return nil, err
		}
		s.log.Error("failed to create session", "err", err, "user_id", user.ID)
		return nil, domain.ErrInternal
	}

	if err := s.users.UpdateLastLoginAt(ctx, user.ID, time.Now().UTC()); err != nil {
		s.log.Error("failed to update last login time", "err", err, "user_id", user.ID)
	}

	s.log.Info("user logged in", "user_id", user.ID, "ip", input.IP)

	return &api.LoginResult{
		User:         user,
		Session:      sessResult.Session,
		SessionToken: sessResult.SessionToken,
		RefreshToken: sessResult.RefreshToken,
	}, nil
}

// logLoginFailure writes the one log line for a refused login, with or
// without audit. It names the error code and the IP, never the submitted
// email: the address may not belong to any account, and the audit record
// already keeps it where access is controlled.
func (s *AuthService) logLoginFailure(msg string, err error, ip string) {
	reason := domain.ErrInternal.Code
	var ae *domain.AuthError
	if errors.As(err, &ae) {
		reason = ae.Code
	}
	s.log.Info(msg, "reason", reason, "ip", ip)
}

// AdminLogin authenticates a user and requires the admin role.
// Non-admin users are rejected with generic credentials_invalid so the
// endpoint never reveals whether an account is an admin.
func (s *AuthService) AdminLogin(ctx context.Context, input api.LoginInput) (*api.LoginResult, error) {
	ctx = sessioncontext.With(ctx, sessioncontext.Admin)
	user, requiresVerification, aerr := s.authenticate(ctx, input)
	if aerr != nil {
		s.logLoginFailure("admin login failed", aerr, input.IP)
		if s.audit != nil {
			// Non-transactional site: the domain error wins, and fail-closed
			// degrades to fail-open (nothing to roll back).
			if err := s.audit.Record(ctx, audit.NewAdminLoginFailedEvent(input.Email, net.ParseIP(input.IP), input.UserAgent)); err != nil {
				s.log.Error("admin login-failed audit record error", "err", err)
			}
		}
		return nil, aerr
	}

	protected, err := appProtectedIdentity(ctx, s.config.AppPermissions, user)
	if err != nil {
		return nil, err
	}
	if !protected {
		// The client sees credentials_invalid so the endpoint never reveals
		// which accounts are administrators; the log may say why.
		s.log.Info("admin login failed", "reason", "not_admin", "user_id", user.ID, "ip", input.IP)
		if s.audit != nil {
			if err := s.audit.Record(ctx, audit.NewAdminLoginFailedEvent(input.Email, net.ParseIP(input.IP), input.UserAgent)); err != nil {
				s.log.Error("admin login-failed audit record error", "err", err)
			}
		}
		return nil, domain.ErrCredentialsInvalid
	}

	if requiresVerification {
		return &api.LoginResult{User: user, RequiresVerification: true}, nil
	}

	// Apply the same account policy used by ordinary login. An explicit admin
	// opt-out does not bypass a global or per-user second-factor requirement.
	required, err := s.enforceTwoFactor(ctx, user)
	if err != nil {
		return nil, err
	}
	if required {
		challenge, aerr := s.twoFactorSvc.challengeWithPassword(ctx, user)
		if aerr != nil {
			return nil, aerr
		}
		return api.NewLoginResult(api.LoginResult{
			User:               user,
			RequiresTwoFactor:  true,
			CodeSent:           challenge.Sent,
			TwoFactorChallenge: challenge.ID,
			TwoFactorExpiresAt: challenge.ExpiresAt,
		}, challenge.BindingToken), nil
	}

	sessResult, err := s.createAuditedLoginSession(ctx, user, input.IP, input.UserAgent, func(sessionID string) audit.Event {
		return audit.NewAdminLoginSuccessEvent(user.ID, sessionID, net.ParseIP(input.IP), input.UserAgent)
	})
	if err != nil {
		if errors.Is(err, domain.ErrCredentialsInvalid) || errors.Is(err, domain.ErrUserBanned) {
			return nil, err
		}
		s.log.Error("failed to create session", "err", err, "user_id", user.ID)
		return nil, domain.ErrInternal
	}

	if err := s.users.UpdateLastLoginAt(ctx, user.ID, time.Now().UTC()); err != nil {
		s.log.Error("failed to update last login time", "err", err, "user_id", user.ID)
	}

	s.log.Info("admin logged in", "user_id", user.ID, "ip", input.IP)

	return &api.LoginResult{
		User:         user,
		Session:      sessResult.Session,
		SessionToken: sessResult.SessionToken,
		RefreshToken: sessResult.RefreshToken,
	}, nil
}

// CreateTrustedSession is the session creation behind Trusted().Session.Create.
// It refuses a user that does not exist or is banned, so a trusted caller
// cannot sign in a banned account. It does not check passwords, email
// verification or a second factor; the caller owns those decisions. A ban
// that lands between this check and the insert is still enforced, because
// every session validation rechecks the ban.
func (s *AuthService) CreateTrustedSession(ctx context.Context, input api.CreateSessionInput) (*api.SessionResult, error) {
	user, err := s.users.GetByID(ctx, input.UserID)
	if err != nil {
		return nil, fmt.Errorf("create session: lookup user: %w", err)
	}
	if user == nil {
		return nil, domain.ErrUserNotFound
	}
	if user.IsBanned {
		return nil, domain.ErrUserBanned
	}
	return s.sessionSvc.Create(ctx, input)
}

// ValidateSession validates a session token and returns its user and session.
func (s *AuthService) ValidateSession(ctx context.Context, tokenRaw string) (*domain.User, *domain.Session, error) {
	session, err := s.sessionSvc.Validate(ctx, tokenRaw)
	if err != nil {
		if isSessionValidationRejection(err) {
			return nil, nil, domain.ErrSessionExpired
		}
		return nil, nil, fmt.Errorf("validate session: %w", err)
	}

	user, err := s.users.GetByID(ctx, session.UserID)
	if err != nil {
		return nil, nil, fmt.Errorf("validate session: lookup: %w", err)
	}
	if user == nil {
		return nil, nil, domain.ErrSessionExpired
	}
	if user.IsBanned {
		return nil, nil, domain.ErrUserBanned
	}

	if s.config.RequireEmailVerification && !user.IsVerified {
		return nil, nil, domain.ErrEmailNotVerified
	}
	return user, session, nil
}

func isSessionValidationRejection(err error) bool {
	return errors.Is(err, domain.ErrSessionNotFound) ||
		errors.Is(err, domain.ErrSessionExpired) ||
		errors.Is(err, domain.ErrSessionRevoked) ||
		errors.Is(err, domain.ErrSessionLifetimeExceeded)
}

// LogoutInput identifies the session to end and the request that ended it.
// UserID, IP and UserAgent are audit attribution only; when UserID is empty
// it is read from the session before deletion.
type LogoutInput struct {
	SessionID string
	UserID    string
	IP        string
	UserAgent string
}

// Logout ends a session.
func (s *AuthService) Logout(ctx context.Context, sessionID string) error {
	return s.LogoutSession(ctx, LogoutInput{SessionID: sessionID})
}

// LogoutSession ends a session and records who ended it, from where.
func (s *AuthService) LogoutSession(ctx context.Context, input LogoutInput) error {
	err := s.withTx(ctx, func(txCtx context.Context) error {
		actorID := input.UserID
		if actorID == "" && s.audit != nil && s.accountSessions != nil {
			session, err := s.accountSessions.GetByID(txCtx, input.SessionID)
			if err != nil {
				return fmt.Errorf("logout: session owner: %w", err)
			}
			if session != nil {
				actorID = session.UserID
			}
		}
		if err := s.sessionSvc.RevokeByID(txCtx, input.SessionID); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.Record(txCtx, audit.NewLogoutEvent(actorID, input.SessionID, net.ParseIP(input.IP), input.UserAgent))
		}
		return nil
	})
	if err != nil {
		s.log.Error("failed to revoke session", "err", err, "session_id", input.SessionID)
		return domain.ErrInternal
	}
	return nil
}

// ChangeName changes a user's display name.
func (s *AuthService) ChangeName(ctx context.Context, input api.ChangeNameInput) error {
	user, err := s.users.GetByID(ctx, input.UserID)
	if err != nil {
		return fmt.Errorf("change name: lookup: %w", err)
	}
	if user == nil {
		return domain.ErrUserNotFound
	}
	if input.Name == "" {
		return domain.ErrNameRequired
	}
	if err := updateUserName(ctx, s.users, user, input.Name, time.Now().UTC()); err != nil {
		s.log.Error("failed to update name", "err", err, "user_id", input.UserID)
		return domain.ErrInternal
	}
	s.log.Info("name changed", "user_id", input.UserID)
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.NewNameChangedEvent(input.UserID)); err != nil {
			return err
		}
	}
	return nil
}

// DeleteAccount deletes a user's account after password verification.
func (s *AuthService) DeleteAccount(ctx context.Context, input api.DeleteAccountInput) error {
	user, err := s.users.GetByID(ctx, input.UserID)
	if err != nil {
		return fmt.Errorf("delete account: lookup: %w", err)
	}
	if user == nil {
		return domain.ErrUserNotFound
	}

	if !user.HasPassword() {
		return domain.ErrPasswordNotSet.WithMessage("This account has no password; delete it with an emailed code")
	}
	verified := *user
	user = &verified
	if err := comparePassword(s.hasher, input.Password, *user.PasswordHash, user.PasswordPepperVersion); err != nil {
		return passwordCompareError(err, domain.ErrPasswordInvalid)
	}

	// Account deletion requires the coordinator: one transaction unwinding
	// org memberships with counter upkeep, session revocation, and the
	// last-usable-admin guard. The library wiring always attaches it; a
	// nil coordinator means a miswired service, which fails closed.
	if s.deletion == nil {
		s.log.Error("account deletion refused: no deletion coordinator attached", "user_id", input.UserID)
		return domain.ErrInternal
	}
	record := func(txCtx context.Context) error {
		if s.audit == nil {
			return nil
		}
		return s.audit.Record(txCtx, audit.NewAccountDeletedEvent(input.UserID))
	}
	if err := s.users.WithAdminGuard(ctx, func(txCtx context.Context) error {
		// Take the coordinator's account guard before the individual user lock.
		// The KDF stays outside locks; its exact snapshot must still authorize
		// deletion after any concurrent password change, reset, or ban.
		if _, err := lockPasswordIdentity(txCtx, s.users, user); err != nil {
			return err
		}
		return s.deletion.DeleteUserAndRecord(txCtx, input.UserID, record)
	}); err != nil {
		s.log.Error("failed to delete account", "err", err, "user_id", input.UserID)
		return err
	}
	s.log.Info("account deleted", "user_id", input.UserID)
	return nil
}

// RequestDeleteAccount sends an account-deletion code.
func (s *AuthService) RequestDeleteAccount(ctx context.Context, userID string) error {
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("request delete account: lookup: %w", err)
	}
	if user == nil {
		return domain.ErrUserNotFound
	}

	if user.HasPassword() {
		return domain.ErrPasswordRequired.WithMessage("This account has a password; delete it with DELETE /auth/account and the password")
	}

	if s.mailer == nil {
		return domain.ErrEmailNotConfigured
	}

	hasValid, err := s.tokens.HasValidByUserAndType(ctx, userID, domain.TokenDeleteAccount)
	if err != nil {
		return fmt.Errorf("request delete account: check outstanding code: %w", err)
	}
	if hasValid {
		// A live but rotation-stale code can never verify — confirming it
		// could only answer expired. Don't report "already sent" for it;
		// clear it and fall through to mint a fresh code instead.
		last, lerr := s.tokens.GetLastByUserAndType(ctx, userID, domain.TokenDeleteAccount)
		if lerr != nil {
			return fmt.Errorf("request delete account: look up outstanding code: %w", lerr)
		}
		if last == nil || last.UsedAt != nil ||
			time.Now().UTC().After(last.ExpiresAt) ||
			!stalePepper(last.CreatedAt, s.config.SecretRotatedAt) {
			return nil
		}
		if derr := s.tokens.DeleteUnusedByUserAndType(ctx, userID, domain.TokenDeleteAccount); derr != nil {
			s.log.Error("failed to clear rotation-stale deletion token", "err", derr, "user_id", userID)
			return domain.ErrInternal
		}
	}

	raw, err := otp.Generate(8)
	if err != nil {
		s.log.Error("failed to generate deletion code", "err", err, "user_id", userID)
		return domain.ErrInternal
	}

	if len(s.config.OTPPepper) == 0 {
		s.log.Error("delete-account request refused: no OTP pepper derived — refusing")
		return domain.ErrInternal
	}

	now := time.Now().UTC()
	token := &domain.VerificationToken{
		ID:        generateID(),
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP(raw, s.config.OTPPepper),
		Type:      domain.TokenDeleteAccount,
		ExpiresAt: now.Add(deleteAccountCodeTTL),
	}

	if err := s.tokens.Create(ctx, token); err != nil {
		s.log.Error("failed to store deletion token", "err", err, "user_id", userID)
		return domain.ErrInternal
	}

	tplData := port.DeleteAccountData{
		AppName:   s.config.AppName,
		Code:      raw,
		ExpiresIn: deleteAccountCodeTTL,
	}
	result, err := s.templates.Render(tplData)
	if err != nil {
		s.log.Error("failed to render deletion email template", "err", err, "user_id", userID)
		if cleanupErr := discardUndeliveredToken(ctx, s.tokens, token.ID); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return domain.ErrInternal
	}

	if err := s.mailer.Send(ctx, newMessage(user.Email, result, tplData)); err != nil {
		s.log.Error("failed to send deletion email", "err", err, "user_id", userID)
		if cleanupErr := discardUndeliveredToken(ctx, s.tokens, token.ID); cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return domain.ErrEmailFailed.WithMessage("Failed to send deletion email")
	}

	return nil
}

// ConfirmDeleteAccount deletes an account using a valid code.
func (s *AuthService) ConfirmDeleteAccount(ctx context.Context, input api.ConfirmDeleteAccountInput) error {
	user, err := s.users.GetByID(ctx, input.UserID)
	if err != nil {
		return fmt.Errorf("confirm delete account: lookup: %w", err)
	}
	if user == nil {
		return domain.ErrUserNotFound
	}

	// The deletion code is an 8-char OTP (~40 bits): low-entropy, stored as
	// HMAC-SHA256(OTPPepper, code). The request carries the user ID, so the
	// candidate is fetched by user+type and compared here in app code with
	// hmac.Equal (verifyOTP) — never a SQL `=` lookup over the MAC, never
	// bcrypt.
	if len(s.config.OTPPepper) == 0 {
		s.log.Error("delete-account confirm refused: no OTP pepper derived — refusing")
		return domain.ErrInternal
	}
	token, err := s.tokens.GetLastByUserAndType(ctx, input.UserID, domain.TokenDeleteAccount)
	if err != nil {
		return fmt.Errorf("confirm delete account: lookup: %w", err)
	}
	if token == nil {
		return domain.ErrCodeInvalid
	}

	if token.Type != domain.TokenDeleteAccount {
		return domain.ErrCodeInvalid
	}

	if token.UsedAt != nil {
		return domain.ErrCodeUsed
	}

	if time.Now().UTC().After(token.ExpiresAt) {
		return domain.ErrCodeExpired
	}

	if !s.config.verifyCode(input.Code, token.TokenHash) {
		// A code from before a secret rotation that no known pepper verifies
		// was hashed under a retired one: expired (request a new code), not
		// invalid (retype it).
		if stalePepper(token.CreatedAt, s.config.SecretRotatedAt) {
			return domain.ErrCodeExpired
		}
		return domain.ErrCodeInvalid
	}

	if token.UserID == nil || *token.UserID != input.UserID {
		return domain.ErrCodeInvalid
	}

	// Claim the validated code and delete atomically. Do not write the token
	// after commit: foreign-key cascades may already have removed its row.
	if s.deletion == nil {
		s.log.Error("account deletion via code refused: no deletion coordinator attached", "user_id", input.UserID)
		return domain.ErrInternal
	}
	record := func(txCtx context.Context) error {
		if s.audit == nil {
			return nil
		}
		return s.audit.Record(txCtx, audit.NewAccountDeletedEvent(input.UserID))
	}
	if err := s.deletion.deleteWithCode(ctx, input.UserID, s.tokens, token, record); err != nil {
		s.log.Error("failed to delete account via code", "err", err, "user_id", input.UserID)
		var authErr *domain.AuthError
		if errors.As(err, &authErr) {
			return err
		}
		return domain.ErrInternal
	}

	s.log.Info("account deleted via code", "user_id", input.UserID)
	return nil
}

// maxEmailLength is the longest address SMTP can carry (RFC 5321 §4.5.3.1.3
// path limit, less the angle brackets).
const maxEmailLength = 254

// normalizeEmail returns the form of raw that go-auth stores and looks up:
// trimmed and lowercased. It accepts only a bare address. A display name, a
// comment, angle brackets, a quoted local part, whitespace, a control
// character or an invisible formatting character (zero-width space, bidi
// override) is rejected rather than stripped.
//
// net/mail accepts all of those, and the address it parses out can differ
// from the text it was given. "attacker@evil.com (ceo@corp.com)" parses to
// attacker@evil.com, so mail goes to the attacker, who can verify it, while
// the stored text names ceo@corp.com. "Name <victim@x.com>" is a second
// account for a mailbox that already has one, because uniqueness compares
// the stored text. Requiring the parsed address to equal the input closes
// both, and keeps CR and LF away from custom mailers. net/mail also takes any
// non-ASCII rune in a local part (RFC 6532), so invisible characters are
// refused here: "ceo​@corp.com" would otherwise display as an address it
// is not.
func normalizeEmail(raw string) (string, error) {
	// Checked before ToLower, which turns invalid bytes into U+FFFD.
	if !utf8.ValidString(raw) {
		return "", domain.ErrInvalidEmail
	}
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > maxEmailLength {
		return "", domain.ErrInvalidEmail
	}
	for _, r := range email {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", domain.ErrInvalidEmail
		}
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return "", domain.ErrInvalidEmail
	}
	return email, nil
}
