package goauth

import (
	"context"
	"fmt"

	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/crypto"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/keyring"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/internal/token"
	"github.com/nazimdjebloun/go-auth/port"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// serviceWiring contains the values New needs after constructing services.
// Repositories and stores retain their original ownership rules.
type serviceWiring struct {
	services            serviceSet
	sessionRepo         *sqlstore.SessionRepository
	tokenRepo           *sqlstore.TokenRepository
	userRepo            *sqlstore.UserRepository
	orgRepo             storage.OrgRepository
	cookies             httpmw.CookieSettings
	auditService        *audit.Service
	twoFactorStore      ratelimit.Store
	twoFactorStoreOwned bool
	recoveryWorker      *service.RecoveryWorker
}

// buildServices keeps the order of repository, audit, and service construction
// explicit. It runs after opening the database and before HTTP wiring.
func buildServices(startupCtx context.Context, cfg *Config, keys keyring.Keys, sqlDB *sqlstore.DB, passwordHasher *service.PasswordHasher, passwordPepperKeys map[uint32][]byte, hasherImpl port.Hasher, redisParts redisWiring) (serviceWiring, error) {
	catalog, err := permissioncatalog.FromConfig(cfg.appPermissions.Permissions, cfg.orgPermissions.Permissions)
	if err != nil {
		return serviceWiring{}, err
	}
	sessionRepo := sqlstore.NewSessionRepository(sqlDB)
	sessionRepo.WithSnapshotCache(redisParts.sessions)
	if cfg.logger != nil {
		sessionRepo.WithLogger(cfg.logger)
	}

	userRepo := sqlstore.NewUserRepository(sqlDB)
	if cfg.appPermissions.Enabled {
		userRepo.WithAppPermissions()
		sessionRepo.WithAppPermissions()
	}
	// Once any pepper key is configured, validate every version present in
	// the database before serving requests. Omitting the
	// option against an already-peppered database still fails closed per-row at
	// login; it never falls back to treating a peppered hash as unpeppered.
	if len(passwordPepperKeys) > 0 {
		storedPepperVersions, err := userRepo.ListPasswordPepperVersions(startupCtx)
		if err != nil {
			return serviceWiring{}, fmt.Errorf("goauth: validating stored password pepper versions: %w", err)
		}
		if err := passwordHasher.ValidateStoredVersions(storedPepperVersions); err != nil {
			return serviceWiring{}, fmt.Errorf("goauth: invalid password pepper configuration: %w", err)
		}
	}
	tokenRepo := sqlstore.NewTokenRepository(sqlDB)
	tokenRepo.WithSnapshotCache(redisParts.tokens)
	inviteRepo := sqlstore.NewInviteRepository(sqlDB)
	providerAccountRepo := sqlstore.NewProviderAccountRepository(sqlDB)
	if keys.OAuthEnc != nil {
		enc, err := crypto.NewEncryptor(keys.OAuthEnc, previousKeys(keys, func(k *keyring.Keys) []byte { return k.OAuthEnc })...)
		if err != nil {
			return serviceWiring{}, fmt.Errorf("goauth: oauth encryptor: %w", err)
		}
		providerAccountRepo.WithDecryptor(enc.DecryptBound)
	}
	auditLogRepo := sqlstore.NewAuditLogRepository(sqlDB)

	genImpl := token.New()

	mailer, err := resolveMailer(cfg)
	if err != nil {
		return serviceWiring{}, err
	}

	templateProvider, urlValidator, err := resolveTemplates(cfg)
	if err != nil {
		return serviceWiring{}, err
	}

	oauthProviders, err := collectOAuthProviders(cfg)
	if err != nil {
		return serviceWiring{}, err
	}

	auditSvc, auditPub, err := startAuditService(cfg, sqlDB)
	if err != nil {
		return serviceWiring{}, err
	}

	commonCfg := service.CommonConfig{
		PasswordAuthenticationDisabled: !cfg.authentication.EmailPassword,
		OAuthAuthenticationDisabled:    !cfg.authentication.OAuth,
		AppName:                        cfg.app.Name,
		BaseURL:                        cfg.app.BaseURL,
		SessionTTL:                     cfg.session.TTL,
		TokenTTL:                       cfg.session.TokenTTL,
		Logger:                         cfg.logger,
		Audit:                          auditPub,
	}

	serviceCfg := service.Config{
		EmailChanges:               sqlstore.NewEmailChangeRepository(sqlDB),
		CommonConfig:               commonCfg,
		InviteOnly:                 !cfg.registration.AllowPublic,
		EmailPassword:              cfg.registration.EmailPassword,
		OAuth:                      cfg.registration.OAuth,
		InviteSignup:               cfg.registration.InviteSignup,
		RequireEmailVerification:   cfg.registration.RequireEmailVerification,
		InviteTTL:                  cfg.registration.InviteTTL,
		VerificationCodeTTL:        cfg.registration.VerificationCodeTTL,
		VerificationResendInterval: cfg.registration.VerificationResendInterval,
		PasswordPolicy:             cfg.security.PasswordPolicy,
		TemplateProvider:           templateProvider,
		URLValidator:               urlValidator,

		RequireEmail2FA:                  cfg.twoFactor.RequireEmail2FA,
		DefaultTwoFactorEnabled:          cfg.twoFactor.DefaultEnabled,
		TwoFactorCodeTTL:                 cfg.twoFactor.CodeTTL,
		TwoFactorBindingKey:              keys.TwoFactor,
		PreviousTwoFactorBindingKey:      previousKey(keys, func(k *keyring.Keys) []byte { return k.TwoFactor }),
		OTPPepper:                        keys.OTPPepper,
		PreviousOTPPepper:                previousKey(keys, func(k *keyring.Keys) []byte { return k.OTPPepper }),
		SecretRotatedAt:                  cfg.secret.RotatedAt,
		DisableTwoFactorChallengeBinding: false,
		TwoFactorChallengeCookieName:     cfg.browser.Cookies.ChallengeName,
		DisableAdminTwoFactor:            cfg.twoFactor.DisableAdminTwoFactor,
	}

	sessionCfg := buildSessionConfig(cfg, auditPub)
	cookies := cookiesFromSession(sessionCfg)
	if cfg.browserEnabled() {
		cookies.ChallengeName = cfg.browser.Cookies.ChallengeName
		cookies.AdminName = cfg.browser.Cookies.AdminName
		cookies.AdminRefreshName = cfg.browser.Cookies.AdminRefreshName
		cookies.AdminChallengeName = cfg.browser.Cookies.AdminChallengeName
	} else {
		serviceCfg.TwoFactorChallengeCookieName = ""
	}

	// Direct session API calls must get the same record-iff-commit guarantee
	// as login: the session mutation and its audit record share one tx.
	sessSvc := service.NewSessionService(sqlDB, sessionRepo, genImpl, sessionCfg)
	var appPermissionsSvc *service.AppPermissionsService
	if cfg.appPermissions.Enabled {
		appRepo := sqlstore.NewAppPermissionsRepository(sqlDB)
		appPermissionsSvc = service.NewAppPermissionsService(sqlDB, userRepo, sessionRepo, sessSvc, appRepo, appRepo, appRepo, appRepo, service.AppPermissionsServiceConfig{Catalog: catalog, Logger: cfg.logger,
			DefaultRoleSlug:       cfg.appPermissions.DefaultRoleSlug,
			RequireAdminTwoFactor: !cfg.twoFactor.DisableAdminTwoFactor,
			RequireUserTwoFactor:  cfg.twoFactor.RequireEmail2FA,
			Audit:                 auditPub,
		})
	}

	verifySvc := service.NewVerificationService(userRepo, tokenRepo, genImpl, mailer, sqlDB, serviceCfg)
	serviceCfg.AppPermissions = appPermissionsSvc

	// The 2FA failure counter gets its own store, deliberately not the
	// rate-limit one.
	//
	// The rate-limit store evicts under pressure — that is what keeps it
	// bounded — and an evicted 2FA counter is a suspicious-activity email
	// that silently never sends, which is exactly the outcome someone
	// grinding second-factor codes wants. Sharing the store would also mean
	// any Redis backend a consumer swaps in has to be reachable for a
	// notification that was never allowed to block a login.
	//
	// Eviction is off here because the key space is closed: one key per
	// account with a 2FA failure in the last hour, keyed by a user ID read
	// from the database, not by anything a caller supplies.
	var twoFactorStore ratelimit.Store
	twoFactorStoreOwned := redisParts.notifications == nil
	if twoFactorStoreOwned {
		twoFactorStore = ratelimit.NewMemoryStore(ratelimit.WithoutEviction(), ratelimit.WithStoreLogger(cfg.logger))
	} else {
		twoFactorStore = redisParts.notifications
	}

	twoFactorSvc := service.NewTwoFactorService(sqlDB, userRepo, sessionRepo, tokenRepo, hasherImpl, mailer, twoFactorStore, serviceCfg, sessSvc)
	twoFactorSvc.AttachSettingsSessions(sessionRepo)

	// Register commits the user row and its audit record in one
	// transaction, so a crash cannot leave an account with no record of its
	// registration (record-iff-commit).
	authSvc := service.NewAuthService(sqlDB, userRepo, sessionRepo, tokenRepo, hasherImpl, genImpl, mailer, serviceCfg, sessSvc, verifySvc, twoFactorSvc)
	authSvc.AttachAccountSessions(sessionRepo)
	passSvc := service.NewPasswordService(userRepo, tokenRepo, hasherImpl, genImpl, mailer, sessionRepo, sqlDB, serviceCfg)
	recoveryRepo := sqlstore.NewRecoveryRepository(sqlDB)
	// Enqueues go through the worker when there is one, so a new request
	// wakes it instead of waiting for its idle poll.
	var recoveryQueue storage.RecoveryEnqueuer = recoveryRepo
	var recoveryWorker *service.RecoveryWorker
	if mailer != nil {
		recoveryWorker = service.NewRecoveryWorker(recoveryRepo, passSvc, verifySvc, cfg.logger)
		recoveryQueue = recoveryWorker.Queue()
	}
	var emailSvc *service.EmailService
	if cfg.security.AllowEmailChange {
		emailSvc = service.NewEmailService(sqlDB, userRepo, sessionRepo, sqlstore.NewEmailChangeRepository(sqlDB), recoveryQueue, sessSvc, twoFactorSvc, hasherImpl, mailer, serviceCfg)
	}
	inviteSvc := service.NewInviteService(userRepo, sessionRepo, inviteRepo, hasherImpl, genImpl, mailer, sqlDB, serviceCfg, sessSvc, twoFactorSvc)
	// Unbanning must commit its audit record with the state change; bans and
	// role changes already get that from the admin guard's own transaction.
	adminSvc := service.NewAdminService(sqlDB, userRepo, sessionRepo, providerAccountRepo, auditLogRepo, hasherImpl, serviceCfg, sessSvc)

	var oauthSvc *service.OAuthService
	if len(oauthProviders) > 0 {
		var encryptor *crypto.Encryptor
		if keys.OAuthEnc != nil {
			encryptor, err = crypto.NewEncryptor(keys.OAuthEnc, previousKeys(keys, func(k *keyring.Keys) []byte { return k.OAuthEnc })...)
			if err != nil {
				return serviceWiring{}, fmt.Errorf("goauth: oauth encryptor: %w", err)
			}
		}
		oauthCfg := service.OAuthServiceConfig{
			AppPermissions:           appPermissionsSvc,
			CommonConfig:             commonCfg,
			RequireEmailVerification: cfg.registration.RequireEmailVerification,
			OAuth:                    cfg.registration.OAuth,
			InviteSignup:             cfg.registration.InviteSignup,
			DefaultTwoFactorEnabled:  cfg.twoFactor.DefaultEnabled,
			InviteOnly:               !cfg.registration.AllowPublic,
			Encryptor:                encryptor,
			DisableAdminTwoFactor:    cfg.twoFactor.DisableAdminTwoFactor,
		}
		oauthSvc = service.NewOAuthService(oauthProviders, providerAccountRepo, userRepo, tokenRepo, hasherImpl, genImpl, sessSvc, verifySvc, sqlDB, oauthCfg)
		oauthSvc.AttachTwoFactor(twoFactorSvc)
		oauthSvc.AttachInvites(inviteRepo)
	}

	var orgPermissionsSvc *service.OrgPermissionsService
	var orgSvc *service.OrgService
	var orgInviteSvc *service.OrgInviteService
	var orgRepo storage.OrgRepository
	if cfg.organizations.Enabled {
		// Role links remain persisted if granular authorization is later disabled.
		// Org deletion must still remove their restrictive references.
		orgStore := sqlstore.NewOrgRepository(sqlDB).WithOrgPermissions()
		if cfg.appPermissions.Enabled {
			orgStore.WithAppPermissions()
		}
		orgPermissionRepo := sqlstore.NewOrgPermissionsRepository(sqlDB)
		if cfg.orgPermissions.Enabled {
			orgPermissionsSvc = service.NewOrgPermissionsService(userRepo, orgStore, sessionRepo, sessSvc, orgPermissionRepo, orgPermissionRepo, orgPermissionRepo, orgPermissionRepo, service.OrgPermissionsServiceConfig{Catalog: catalog, Logger: cfg.logger, RequireUserTwoFactor: cfg.twoFactor.RequireEmail2FA, Audit: auditPub})
		}
		orgRepo = orgStore
		orgInviteRepo := sqlstore.NewOrgInviteRepository(sqlDB)
		orgSvc = service.NewOrgService(orgRepo, userRepo, sessionRepo, sqlDB, service.OrgServiceConfig{
			AppPermissions:  appPermissionsSvc,
			OrgPermissions:  orgPermissionsSvc,
			RoleAssignments: orgPermissionRepo,
			MaxOrgsPerUser:  cfg.organizations.MaxOrgsPerUser,
			Logger:          cfg.logger,
			Audit:           auditPub,
		})
		orgInviteSvc = service.NewOrgInviteService(orgInviteRepo, orgRepo, userRepo, sqlDB, genImpl, mailer, service.OrgInviteServiceConfig{
			OrgPermissions:   orgPermissionsSvc,
			MaxOrgsPerUser:   cfg.organizations.MaxOrgsPerUser,
			InviteTTL:        cfg.organizations.InviteTTL,
			BaseURL:          cfg.app.BaseURL,
			AppName:          cfg.app.Name,
			TemplateProvider: templateProvider,
			URLValidator:     urlValidator,
			Logger:           cfg.logger,
			Audit:            auditPub,
		})
	}

	if orgPermissionsSvc != nil {
		orgPermissionsSvc.AttachOrgService(orgSvc)
	}

	// One shared account-deletion coordinator for both services: every
	// deletion path (admin, password-confirmed, code-confirmed) runs the
	// same transactional invariants — org counter upkeep, session
	// revocation, last-usable-admin guard. orgRepo is nil when
	// organizations are disabled, and the coordinator skips membership
	// upkeep in that case.
	accountDeletion := service.NewAccountDeletion(sqlDB, sqlstore.NewOrgRepository(sqlDB), sessionRepo, userRepo)
	authSvc.AttachAccountDeletion(accountDeletion)
	adminSvc.AttachAccountDeletion(accountDeletion)

	return serviceWiring{
		services: serviceSet{
			Email: emailSvc,
			Auth:  authSvc, Password: passSvc, Session: sessSvc,
			Verify: verifySvc, Invite: inviteSvc, Admin: adminSvc,
			OAuth: oauthSvc, Org: orgSvc, OrgInvite: orgInviteSvc,
			TwoFactor: twoFactorSvc, AuditLog: auditLogRepo,
			AppPermissions: appPermissionsSvc,
			OrgPermissions: orgPermissionsSvc,
		},
		sessionRepo: sessionRepo, tokenRepo: tokenRepo, userRepo: userRepo,
		orgRepo: orgRepo, cookies: cookies, auditService: auditSvc,
		twoFactorStore:      twoFactorStore,
		twoFactorStoreOwned: twoFactorStoreOwned,
		recoveryWorker:      recoveryWorker,
	}, nil
}

// startAuditService builds and starts the durable audit pipeline when it is
// enabled. The record store writes audit_log rows in the caller's
// transaction; external delivery sinks are fed from the audit_outbox table
// by the dispatcher. Both return values are nil when auditing is off, which
// every caller treats as "do not record".
func startAuditService(cfg *Config, sqlDB *sqlstore.DB) (*audit.Service, service.AuditPublisher, error) {
	if !cfg.audit.Enabled {
		return nil, nil, nil
	}

	auditCfg := audit.ServiceConfig{
		FailureMode:        cfg.audit.FailureMode,
		Workers:            cfg.audit.Workers,
		BatchSize:          cfg.audit.BatchSize,
		FlushInterval:      cfg.audit.FlushInterval,
		RetentionDays:      cfg.audit.RetentionDays,
		EnqueueFailureMode: cfg.audit.EnqueueFailureMode,
		MaxAttempts:        cfg.audit.MaxAttempts,
		ClaimLease:         cfg.audit.ClaimLease,
		OutboxMaxAge:       cfg.audit.OutboxMaxAge,
		DeadLetterTTL:      cfg.audit.DeadLetterTTL,
		OutboxMaxRows:      cfg.audit.OutboxMaxRows,
	}

	deliverySinks := append([]audit.EventSink(nil), cfg.audit.Sinks...)
	hasDeliverySinks := len(deliverySinks) > 0
	var outbox audit.OutboxStore
	if hasDeliverySinks {
		// Reject an unsafe lease or an unbounded sink before constructing
		// the write path. Continuing without an outbox would make Record
		// dereference a nil store and, worse, advertise delivery that can
		// never happen.
		if err := audit.ValidateConfig(auditCfg, deliverySinks...); err != nil {
			return nil, nil, fmt.Errorf("goauth: invalid audit delivery configuration: %w", err)
		}
		outbox = sqlstore.NewOutboxRepository(sqlDB)
	}

	auditSvc := audit.NewService(
		auditCfg,
		sqlDB,
		sqlstore.NewRecordRepository(sqlDB),
		outbox,
		cfg.logger,
	)
	for _, sink := range deliverySinks {
		auditSvc.AddSink(sink)
	}
	if err := auditSvc.Start(context.Background()); err != nil {
		return nil, nil, fmt.Errorf("goauth: start audit service: %w", err)
	}
	return auditSvc, auditSvc, nil
}

// buildSessionConfig maps the public SessionConfig/CookieConfig fields onto
// the service layer's own shape. It reads cfg.resolved.cookieSecure, never
// cfg.browser.Cookies.Insecure — the former is the value applyDefaults resolved, the
// latter is unresolved consumer intent.
func buildSessionConfig(cfg *Config, auditPub service.AuditPublisher) service.SessionConfig {
	sessionCfg := service.DefaultSessionConfig()
	sessionCfg.RequireEmailVerification = cfg.registration.RequireEmailVerification
	sessionCfg.Duration = cfg.session.TTL
	sessionCfg.IdleTTL = cfg.session.IdleTTL
	sessionCfg.RefreshTTL = cfg.session.RefreshTokenTTL
	sessionCfg.MaxLifetime = cfg.session.MaxLifetime
	sessionCfg.GraceWindow = cfg.resolved.graceWindow
	sessionCfg.TouchDebounce = cfg.resolved.touchDebounce
	if cfg.browserEnabled() {
		sessionCfg.CookieName = cfg.browser.Cookies.Name
		sessionCfg.RefreshCookieName = cfg.browser.Cookies.RefreshName
		sessionCfg.Domain = cfg.browser.Cookies.Domain
		sessionCfg.Path = "/"
		sessionCfg.Secure = cfg.resolved.cookieSecure
		sessionCfg.SameSite = cfg.browser.Cookies.SameSite
	}
	sessionCfg.Logger = cfg.logger
	sessionCfg.Audit = auditPub
	return sessionCfg
}
