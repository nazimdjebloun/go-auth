package service

import (
	"context"
	"log/slog"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
)

// adminSessionStore is AdminService's session dependency: listing a user's
// sessions (AdminListUserSessions) and revoking one by id
// (AdminRevokeUserSession) — SessionReader and SessionRevoker, not the full
// storage.SessionRepository.
type adminSessionStore interface {
	storage.SessionReader
	storage.SessionRevoker
}

// AdminService provides administrator operations.
type AdminService struct {
	users      storage.UserRepository
	sessions   adminSessionStore
	providers  storage.ProviderAccountRepository
	auditLogs  storage.AuditLogRepository
	hasher     port.Hasher
	config     Config
	sessionSvc *SessionService
	log        *slog.Logger
	audit      AuditPublisher

	// txManager makes a state change and its audit record one transaction on
	// paths that have no guard of their own (unbanning). Required at
	// construction.
	txManager storage.TxManager

	// deletion carries the transactional account-deletion invariants. It is
	// attached by the library's wiring; see AccountDeletion for why it can
	// legitimately be nil (mock-built services).
	deletion *AccountDeletion
}

// AttachAccountDeletion wires the shared transactional account-deletion
// coordinator into this service. Called by the library's own construction;
// safe to call once, before the service handles requests.
func (s *AdminService) AttachAccountDeletion(d *AccountDeletion) {
	s.deletion = d
}

// NewAdminService returns an administrator service.
// It panics if txManager is nil, including a typed nil.
func NewAdminService(
	txManager storage.TxManager,
	users storage.UserRepository,
	sessions adminSessionStore,
	providers storage.ProviderAccountRepository,
	auditLogs storage.AuditLogRepository,
	hasher port.Hasher,
	config Config,
	sessionSvc *SessionService,
) *AdminService {
	requireTxManager(txManager)
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &AdminService{
		txManager:  txManager,
		users:      users,
		sessions:   sessions,
		providers:  providers,
		auditLogs:  auditLogs,
		hasher:     hasher,
		config:     config,
		sessionSvc: sessionSvc,
		log:        config.Logger,
		audit:      config.Audit,
	}
}

// requireAdminRole verifies actorID is a current, non-banned admin. Shared
// by AdminService (every exported method) and OrgService (its AdminX
// methods) — one implementation of a security check used in two services,
// rather than two copies that could drift. The HTTP layer's
// RequireRole(domain.RoleAdmin) middleware pre-checks the same thing, but
// this is the real authority: it also protects the "call it without HTTP"
// path the root package advertises (auth.Services().Admin.BanUser(ctx, ...)),
// which has no middleware in front of it at all.
func requireAdminRole(ctx context.Context, users storage.UserRepository, actorID string) error {
	if actorID == "" {
		return domain.ErrForbidden
	}
	actor, err := users.GetByID(ctx, actorID)
	if err != nil {
		return err
	}
	if actor == nil || actor.Role != domain.RoleAdmin || actor.IsBanned {
		return domain.ErrForbidden
	}
	return nil
}

func (s *AdminService) requireAdmin(ctx context.Context, actorID string) error {
	return requireAdminRole(ctx, s.users, actorID)
}
