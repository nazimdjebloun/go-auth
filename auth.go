// Package goauth provides authentication services and HTTP handlers.
package goauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/httpmw"
	"github.com/nazimdjebloun/go-auth/internal/httproutes"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
	"github.com/nazimdjebloun/go-auth/ratelimit"
)

// Auth is a configured go-auth instance.
type Auth struct {
	permissionCatalog   *permissioncatalog.Catalog
	permissionSync      *service.PermissionSyncService
	cfg                 Config
	redis               redisWiring
	twoFactorStoreOwned bool
	pool                *pgxpool.Pool
	db                  *sqlstore.DB
	services            serviceSet
	routes              []httproutes.Entry

	// cookies is the resolved session/refresh cookie scope, built once in
	// New() via cookiesFromSession. Facade helpers and all wiring read it —
	// nothing pulls cookie names off the session service at request time.
	cookies httpmw.CookieSettings

	authMW      func(http.Handler) http.Handler
	adminMW     func(http.Handler) http.Handler
	rateLimitMW func(http.Handler) http.Handler
	corsMW      func(http.Handler) http.Handler
	orgMemberMW func(http.Handler) http.Handler

	auditService *audit.Service

	// twoFactorStore may use a caller-owned Redis client. Only a default
	// memory store is owned by this Auth instance.
	twoFactorStore ratelimit.Store
	maintenance    *maintenanceRunner
	recoveryWorker *service.RecoveryWorker

	// shutdownOnce makes Shutdown and Close run the shutdown once; later
	// calls return the first result.
	shutdownOnce sync.Once
	shutdownErr  error

	// preflightPaths records, per ServeMux, the paths whose exact OPTIONS twin
	// Mount or Handle registered, so a shared path registers it once.
	preflightMu    sync.Mutex
	preflightPaths map[*http.ServeMux]map[string]bool
}

// serviceSet keeps the concrete instances needed by internal HTTP wiring.
// The public Services value exposes their operation methods through interfaces.
type serviceSet struct {
	Email          *service.EmailService
	Auth           *service.AuthService
	Password       *service.PasswordService
	Session        *service.SessionService
	Verify         *service.VerificationService
	Invite         *service.InviteService
	Admin          *service.AdminService
	OAuth          *service.OAuthService
	Org            *service.OrgService
	OrgInvite      *service.OrgInviteService
	TwoFactor      *service.TwoFactorService
	AuditLog       storage.AuditLogRepository
	AppPermissions *service.AppPermissionsService
	OrgPermissions *service.OrgPermissionsService
}

// Services returns authentication flows and authorized management capabilities.
// No field is nil: an optional capability whose feature is off answers every
// call with that feature's error, such as domain.ErrOrganizationsDisabled. For
// self-service use Account(actor); use Trusted only when the caller
// deliberately owns authentication/authorization.
func (a *Auth) Services() Services {
	s := Services{
		Auth: authOperations{a.services.Auth}, Password: passwordOperations{a.services.Password},
		Session: sessionOperations{a.services.Session}, Verify: verifyOperations{a.services.Verify},
		Invite: inviteOperations{a.services.Invite}, AdminInvite: adminInviteOperations{a.services.Invite},
		Admin: adminOperations{a.services.Admin}, TwoFactor: twoFactorOperations{a.services.TwoFactor},
		Email: disabledEmailOperations{}, OAuth: disabledOAuthOperations{},
		Org: disabledOrgOperations{}, AdminOrg: disabledAdminOrgOperations{}, OrgInvite: disabledOrgInviteOperations{},
		AppPermissions: disabledAppPermissionsOperations{}, OrgPermissions: disabledOrgPermissionsOperations{},
	}
	if a.services.Email != nil {
		s.Email = emailOperations{a.services.Email}
	}
	if a.services.OAuth != nil {
		s.OAuth = oauthOperations{a.services.OAuth}
	}
	if a.services.Org != nil {
		s.Org = orgOperations{a.services.Org}
		s.AdminOrg = adminOrgOperations{a.services.Org}
	}
	if a.services.OrgInvite != nil {
		s.OrgInvite = orgInviteOperations{a.services.OrgInvite}
	}
	if a.services.AppPermissions != nil {
		s.AppPermissions = appPermissionsOperations{a.services.AppPermissions}
	}
	if a.services.OrgPermissions != nil {
		s.OrgPermissions = orgPermissionsOperations{a.services.OrgPermissions}
	}
	return s
}

// Embed restricted interfaces so the returned concrete values cannot be widened
// by a type assertion to recover the underlying service's trusted methods.
type authOperations struct{ AuthOperations }
type passwordOperations struct{ PasswordOperations }
type sessionOperations struct{ SessionOperations }
type verifyOperations struct{ VerifyOperations }
type inviteOperations struct{ InviteOperations }
type oauthOperations struct{ OAuthOperations }
type orgOperations struct{ OrgOperations }
type orgInviteOperations struct{ OrgInviteOperations }
type twoFactorOperations struct{ TwoFactorOperations }
type adminInviteOperations struct{ AdminInviteOperations }
type adminOrgOperations struct{ AdminOrgOperations }
type emailOperations struct{ EmailOperations }
type adminOperations struct{ AdminOperations }
type appPermissionsOperations struct{ AppPermissionsOperations }
type orgPermissionsOperations struct{ OrgPermissionsOperations }

// Trusted returns primitives for explicitly trusted backend integration.
// Session.Create does not authenticate a password, enforce verification or complete MFA;
// it does refuse a missing or banned user.
// Reassigning a field on the returned value does not change this Auth instance.
// No field is nil: an optional capability whose feature is off answers every
// call with that feature's error.
func (a *Auth) Trusted() TrustedServices {
	s := TrustedServices{
		Auth: a.services.Auth, Password: a.services.Password,
		Session: trustedSessionOperations{a.services.Session, a.services.Auth}, Verify: a.services.Verify,
		Invite: a.services.Invite, Admin: a.services.Admin,
		TwoFactor: a.services.TwoFactor, AuditLog: trustedAuditLog{a.services.AuditLog},
		Email: disabledEmailOperations{}, OAuth: disabledTrustedOAuthOperations{},
		Org: disabledTrustedOrgOperations{}, OrgInvite: disabledTrustedOrgInviteOperations{},
		AppPermissions: disabledAppPermissionsOperations{}, OrgPermissions: disabledOrgPermissionsOperations{},
	}
	if a.services.Email != nil {
		s.Email = a.services.Email
	}
	if a.services.OAuth != nil {
		s.OAuth = a.services.OAuth
	}
	if a.services.Org != nil {
		s.Org = a.services.Org
	}
	if a.services.OrgInvite != nil {
		s.OrgInvite = a.services.OrgInvite
	}
	if a.services.AppPermissions != nil {
		s.AppPermissions = a.services.AppPermissions
	}
	if a.services.OrgPermissions != nil {
		s.OrgPermissions = a.services.OrgPermissions
	}
	return s
}

// defaultStartupTimeout bounds New when its context has no deadline.
const defaultStartupTimeout = 10 * time.Second

// New builds the Auth instance from a config produced by NewConfig(opts...)
// — the only supported way to configure go-auth. New clones the configuration,
// resolves defaults, and validates all settings again before deriving keys or
// initializing services. One Config can start any number of instances; New
// never changes it.
//
// ctx bounds startup: connecting to and checking the database, Redis, and the
// permission sync. Startup ends at ctx's deadline or cancellation; a context
// without a deadline gets a ten-second one. Background workers do not
// inherit ctx; they run until Shutdown or Close.
func New(ctx context.Context, in *Config) (_ *Auth, err error) {
	cfg, keys, err := prepareConfig(in)
	if err != nil {
		return nil, err
	}
	defer func() {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("goauth: startup exceeded the default %s deadline; pass New a context with a longer deadline, or pre-provision the catalog with goauth.SyncPermissions(ctx, cfg) first: %w", cfg.startupTimeout, err)
		}
	}()
	catalog, err := permissioncatalog.FromConfig(cfg.appPermissions.Permissions, cfg.orgPermissions.Permissions)
	if err != nil {
		return nil, err
	}
	passwordHasher, passwordPepperKeys, err := buildPasswordHasher(&cfg)
	if err != nil {
		return nil, err
	}
	var hasherImpl port.Hasher = passwordHasher
	if err := requireDriverSupport(&cfg); err != nil {
		return nil, err
	}

	startupCtx, cancelStartup := ctx, context.CancelFunc(func() {})
	if _, ok := ctx.Deadline(); !ok {
		startupCtx, cancelStartup = context.WithTimeout(ctx, cfg.startupTimeout)
	}
	defer cancelStartup()
	pool, sqlDB, err := openDatabase(startupCtx, &cfg)
	if err != nil {
		return nil, err
	}
	constructed := false
	defer func() {
		if !constructed && cfg.app.Database.opened && sqlDB != nil {
			_ = sqlDB.Close()
		}
	}()
	if err := sqlDB.PingContext(startupCtx); err != nil {
		return nil, fmt.Errorf("goauth: startup database connection: %w", err)
	}
	if err := CheckSchema(startupCtx, sqlDB.DB, string(cfg.app.Database.Driver)); err != nil {
		return nil, newStartupSchemaError(string(cfg.app.Database.Driver), err)
	}
	redisParts, err := buildRedis(startupCtx, &cfg, keys)
	if err != nil {
		return nil, err
	}
	wired, err := buildServices(startupCtx, &cfg, keys, sqlDB, passwordHasher, passwordPepperKeys, hasherImpl, redisParts)
	if err != nil {
		return nil, err
	}
	syncer := service.NewPermissionSyncService(wired.userRepo, sqlstore.NewPermissionCatalogRepository(sqlDB), catalog, cfg.logger)
	syncErr := syncer.SyncPermissionsOnStartup(startupCtx)
	if syncErr != nil {
		if wired.auditService != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = wired.auditService.Stop(stopCtx)
			cancel()
		}
		if wired.twoFactorStoreOwned {
			if closer, ok := wired.twoFactorStore.(ratelimit.StoreCloser); ok {
				closer.Close()
			}
		}
		return nil, fmt.Errorf("goauth: startup permission sync: %w", syncErr)
	}
	if redisParts.rate != nil {
		cfg.rateLimit.Store = redisParts.rate
	}
	// Allocate owned rate-limit resources only after every fallible startup
	// step succeeds. A reusable Config carries no library-owned store.
	if cfg.httpRateLimitEnabled() && cfg.rateLimit.Store == nil {
		cfg.rateLimit.Store = ratelimit.NewMemoryStore(ratelimit.WithStoreLogger(cfg.logger))
	}
	var httpParts httpWiring
	if cfg.browserEnabled() {
		httpParts = buildHTTP(&cfg, wired)
	}

	maintenance := newMaintenanceRunner(cfg.maintenance, collectMaintenanceTargets(wired.sessionRepo, wired.tokenRepo))
	if !cfg.maintenance.Disabled {
		maintenance.start()
	}

	constructed = true
	if wired.recoveryWorker != nil {
		wired.recoveryWorker.Start(context.Background())
	}
	return &Auth{
		permissionCatalog:   catalog,
		permissionSync:      syncer,
		cfg:                 cfg,
		redis:               redisParts,
		twoFactorStoreOwned: wired.twoFactorStoreOwned,
		pool:                pool,
		db:                  sqlDB,
		cookies:             wired.cookies,
		authMW:              httpParts.authMW,
		adminMW:             httpParts.adminMW,
		rateLimitMW:         httpParts.rateLimitMW,
		corsMW:              httpParts.corsMW,
		orgMemberMW:         httpParts.orgMemberMW,
		auditService:        wired.auditService,
		twoFactorStore:      wired.twoFactorStore,
		maintenance:         maintenance,
		recoveryWorker:      wired.recoveryWorker,
		services:            wired.services,
		routes:              httpParts.routes,
	}, nil
}

// AuditDeliveryStats returns the current durable-delivery observability
// surface: pending backlog, oldest undelivered age, and the cumulative
// delivery counters (record_lost, dead_lettered, delivery_dropped, …). Nil
// when audit logging is disabled.
func (a *Auth) AuditDeliveryStats(ctx context.Context) *audit.DeliveryStats {
	if a.auditService == nil {
		return nil
	}
	stats := a.auditService.DeliveryStats(ctx)
	return &stats
}

// defaultShutdownTimeout bounds Close.
const defaultShutdownTimeout = 5 * time.Second

// Shutdown stops background work and closes owned resources. Stop and drain
// HTTP requests and direct service calls before calling it. Caller-supplied
// databases, pools, Redis clients, rate-limit stores, mailers, and sinks
// remain caller-owned.
//
// It cancels the recovery worker, expired-row maintenance, and audit
// delivery, then waits for them until ctx ends. Owned stores and the
// database go-auth opened are closed either way, so a worker still running
// when ctx ends finds them closed. The result joins every failure: workers
// that had not stopped when ctx ended, an audit stop error, and a database
// close error. Only the first call does the work; later calls, from either
// Shutdown or Close, return its result.
func (a *Auth) Shutdown(ctx context.Context) error {
	a.shutdownOnce.Do(func() { a.shutdownErr = a.shutdown(ctx) })
	return a.shutdownErr
}

// Close is Shutdown with a five-second deadline. It makes Auth an io.Closer,
// so defer auth.Close() works; use Shutdown to choose the deadline.
func (a *Auth) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
	defer cancel()
	return a.Shutdown(ctx)
}

func (a *Auth) shutdown(ctx context.Context) error {
	var errs []error
	// Workers stop in parallel and before the stores and database they use.
	type stopper struct {
		name string
		stop func() error
	}
	var stoppers []stopper
	if a.recoveryWorker != nil {
		stoppers = append(stoppers, stopper{"recovery worker", func() error { a.recoveryWorker.Stop(); return nil }})
	}
	if a.maintenance != nil {
		stoppers = append(stoppers, stopper{"maintenance", func() error { a.maintenance.stop(); return nil }})
	}
	if a.auditService != nil {
		stoppers = append(stoppers, stopper{"audit delivery", func() error { return a.auditService.Stop(ctx) }})
	}
	type stopped struct {
		name string
		err  error
	}
	done := make(chan stopped, len(stoppers))
	pending := map[string]bool{}
	for _, s := range stoppers {
		pending[s.name] = true
		go func() { done <- stopped{s.name, s.stop()} }()
	}
wait:
	for len(pending) > 0 {
		select {
		case r := <-done:
			if r.err == nil {
				delete(pending, r.name)
				continue
			}
			if ctx.Err() != nil {
				break wait // it gave up waiting with ctx: still pending
			}
			delete(pending, r.name)
			errs = append(errs, fmt.Errorf("goauth: stop %s: %w", r.name, r.err))
		case <-ctx.Done():
			break wait
		}
	}
	if len(pending) > 0 {
		names := make([]string, 0, len(pending))
		for name := range pending {
			names = append(names, name)
		}
		sort.Strings(names)
		errs = append(errs, fmt.Errorf("goauth: shutdown ended before %s stopped: %w", strings.Join(names, ", "), ctx.Err()))
	}
	// Only close a rate-limit Store this library constructed itself (the
	// default path, no RateLimitConfig.Store) — a
	// consumer-supplied Store is a live object the consumer owns.
	if !a.cfg.set.rateLimitStore && a.cfg.rateLimit != nil {
		if closer, ok := a.cfg.rateLimit.Store.(ratelimit.StoreCloser); ok {
			closer.Close()
		}
	}
	// The 2FA notify store has no such caveat — New always builds it.
	if closer, ok := a.twoFactorStore.(ratelimit.StoreCloser); ok && a.twoFactorStoreOwned {
		closer.Close()
	}
	if a.cfg.app.Database.opened && a.db != nil {
		if err := a.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("goauth: close database: %w", err))
		}
	}
	return errors.Join(errs...)
}
