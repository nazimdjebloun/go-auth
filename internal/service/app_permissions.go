package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"log/slog"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
	"github.com/nazimdjebloun/go-auth/port"
)

// AppPermissionsService owns current-role authorization and transactional management.
type AppPermissionsService struct {
	permissions port.AppPermissionReader
	defaults    port.PermissionDefaults
	roles       port.AppRoleStore
	state       port.AppAuthorizationState
	users       port.UserRepository
	sessions    port.SessionIdentityReader
	sessionSvc  *SessionService
	tx          port.TxManager
	config      AppPermissionsServiceConfig
}

// AppPermissionsServiceConfig retains security policy outside mutable definitions.
type AppPermissionsServiceConfig struct {
	Catalog               *permissioncatalog.Catalog
	Logger                *slog.Logger
	DefaultRoleSlug       string
	RequireAdminTwoFactor bool
	RequireUserTwoFactor  bool
	Audit                 AuditPublisher
}

// NewAppPermissionsService reuses SQL transaction, session and audit dependencies.
func NewAppPermissionsService(tx port.TxManager, users port.UserRepository, sessions port.SessionIdentityReader, sessionSvc *SessionService, permissions port.AppPermissionReader, defaults port.PermissionDefaults, roles port.AppRoleStore, state port.AppAuthorizationState, cfg AppPermissionsServiceConfig) *AppPermissionsService {
	if cfg.Catalog == nil {
		cfg.Catalog = permissioncatalog.Default()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	requireTxManager(tx)
	if cfg.DefaultRoleSlug == "" {
		cfg.DefaultRoleSlug = "user"
	}
	return &AppPermissionsService{tx: tx, users: users, sessions: sessions, sessionSvc: sessionSvc, permissions: permissions, defaults: defaults, roles: roles, state: state, config: cfg}
}

var appSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,79}$`)

type appManagementContextKey struct{}

func validateAppKey(key string) error {
	if !permissioncatalog.ValidKey(key) {
		return domain.ErrInvalidPermissionKey
	}
	return nil
}

func appInvalid(message string) error { return domain.NewError("invalid_input", message) }

func validateAppID(id string) error {
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.String() != id {
		return appInvalid("Expected a lowercase, hyphenated UUID identifier")
	}
	return nil
}

func validateAppMetadata(name, description string) error {
	if !utf8.ValidString(name) || !utf8.ValidString(description) || strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > 120 || len(description) > 4096 {
		return appInvalid("Name is required (maximum 120 characters); description maximum is 4096 bytes")
	}
	return nil
}

func appPage(limit, offset int) (int, error) {
	if limit < 0 || limit > 100 || offset < 0 {
		return 0, appInvalid("Limit must be 0..100 and offset nonnegative")
	}
	if limit == 0 {
		limit = 20
	}
	return limit, nil
}

func (s *AppPermissionsService) current(ctx context.Context, userID string) (*domain.User, *domain.AppRole, error) {
	if userID == "" {
		return nil, nil, domain.ErrForbidden
	}
	var user *domain.User
	var err error
	if ctx.Value(appManagementContextKey{}) != nil {
		user, err = s.users.GetByIDForUpdate(ctx, userID)
	} else {
		user, err = s.users.GetByID(ctx, userID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("loading permission actor: %w", err)
	}
	if user == nil || user.IsBanned || user.AppRoleID == nil {
		return nil, nil, domain.ErrForbidden
	}
	role, err := s.roles.RoleByID(ctx, *user.AppRoleID)
	if err != nil {
		return nil, nil, fmt.Errorf("loading actor role: %w", err)
	}
	if role == nil || !role.IsEnabled {
		return nil, nil, domain.ErrForbidden
	}
	return user, role, nil
}

func (s *AppPermissionsService) assurance(ctx context.Context, actor api.AppPermissionActor, user *domain.User, role *domain.AppRole, checkTwoFactor bool) error {
	if s.sessionSvc != nil {
		if err := s.sessionSvc.checkUserAccess(user); err != nil {
			return err
		}
	}
	requireSecondFactor := checkTwoFactor && (s.config.RequireUserTwoFactor || user.TwoFactorEnabled ||
		(role.IsAdmin() && s.config.RequireAdminTwoFactor))
	if actor.SessionID == "" {
		if requireSecondFactor {
			return domain.ErrTwoFactorRequired
		}
		return nil
	}
	if s.sessions == nil || s.sessionSvc == nil {
		return domain.ErrForbidden
	}
	session, err := s.sessions.GetByID(ctx, actor.SessionID)
	if err != nil {
		return fmt.Errorf("loading permission actor session: %w", err)
	}
	if session == nil || session.UserID != user.ID {
		return domain.ErrForbidden
	}
	if err := s.sessionSvc.checkSession(session); err != nil {
		return err
	}
	if requireSecondFactor && (session.TwoFactorVerifiedAt == nil || session.TwoFactorVerifiedAt.IsZero()) {
		return domain.ErrTwoFactorRequired
	}
	return nil
}

// IsProtectedAdmin resolves identity without delegable permission or session checks.
// Runtime privileged operations must additionally verify their session assurance.
func (s *AppPermissionsService) IsProtectedAdmin(ctx context.Context, userID string) (bool, error) {
	_, role, err := s.current(ctx, userID)
	if errors.Is(err, domain.ErrForbidden) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return role.IsAdmin(), nil
}

// CheckPermission distinguishes installed delegation from fixed library admin access.
func (s *AppPermissionsService) CheckPermission(ctx context.Context, input api.CheckAppPermissionInput) (*api.AppPermissionDecision, error) {
	key := input.PermissionKey
	if input.Permission.Key != "" {
		if key != "" && key != input.Permission.Key {
			s.config.Logger.Error("permission denied: conflicting permission key", "key", input.Permission.Key)
			return &api.AppPermissionDecision{}, nil
		}
		key = input.Permission.Key
	}
	input.PermissionKey = key
	if _, known := s.config.Catalog.Lookup(permission.ScopeApp, key); !known {
		s.config.Logger.Error("permission denied: key is not registered in the running binary", "scope", "app", "key", key)
		return &api.AppPermissionDecision{}, nil
	}
	if err := validateAppKey(input.PermissionKey); err != nil {
		return nil, err
	}
	user, role, err := s.current(ctx, input.Actor.UserID)
	if errors.Is(err, domain.ErrForbidden) {
		return &api.AppPermissionDecision{}, nil
	}
	if err != nil {
		return nil, err
	}
	library := strings.HasPrefix(input.PermissionKey, "goauth.app.")
	if err := s.assurance(ctx, input.Actor, user, role, true); err != nil {
		return nil, err
	}
	p, err := s.permissions.PermissionByKey(ctx, input.PermissionKey)
	if err != nil {
		return nil, fmt.Errorf("loading permission definition: %w", err)
	}
	if p != nil && !p.IsEnabled {
		s.config.Logger.Warn("permission check denied: declared definition is disabled", "scope", "app", "key", key)
	}
	if p == nil || !p.IsEnabled || p.IsSystem != library {
		return &api.AppPermissionDecision{}, nil
	}
	if role.SystemKey != nil && *role.SystemKey == "user" && !permissioncatalog.DefaultRoleAllowed(permissioncatalog.Definition{Scope: permission.ScopeApp, Key: key}, permissioncatalog.RoleAppUser) {
		return &api.AppPermissionDecision{}, nil
	}
	if role.IsAdmin() {
		return &api.AppPermissionDecision{Allowed: true}, nil
	}
	keys, err := s.permissions.RolePermissionKeys(ctx, role.ID)
	if err != nil {
		return nil, fmt.Errorf("loading role grants: %w", err)
	}
	return &api.AppPermissionDecision{Allowed: slices.Contains(keys, input.PermissionKey)}, nil
}

// RequirePermission returns forbidden on denial and preserves infrastructure failures.
func (s *AppPermissionsService) RequirePermission(ctx context.Context, input api.CheckAppPermissionInput) error {
	decision, err := s.CheckPermission(ctx, input)
	if err != nil {
		return err
	}
	if !decision.Allowed {
		return domain.ErrForbidden
	}
	return nil
}

func (s *AppPermissionsService) require(ctx context.Context, actor api.AppPermissionActor, key string) error {
	return s.RequirePermission(ctx, api.CheckAppPermissionInput{Actor: actor, PermissionKey: key})
}

func (s *AppPermissionsService) requireProtectedAdmin(ctx context.Context, actor api.AppPermissionActor, checkAssurance bool) error {
	user, role, err := s.current(ctx, actor.UserID)
	if err != nil {
		return err
	}
	if !role.IsAdmin() {
		return domain.ErrForbidden
	}
	if checkAssurance {
		return s.assurance(ctx, actor, user, role, true)
	}
	return nil
}

// withMutation shares the existing all-user admin guard before taking app state.
// This also serializes demotion/ban/deletion with actor authorization rechecks.
func (s *AppPermissionsService) withMutation(ctx context.Context, actor api.AppPermissionActor, key string, fn func(context.Context) error) error {
	return s.withConditionalMutation(ctx, actor, key, func(ctx context.Context) (bool, error) {
		err := fn(ctx)
		return err == nil, err
	})
}

// withConditionalMutation preserves the same guards and authorization checks,
// but advances the global revision only when the callback reports a change.
func (s *AppPermissionsService) withConditionalMutation(ctx context.Context, actor api.AppPermissionActor, key string, fn func(context.Context) (bool, error)) error {
	return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
		if err := s.state.LockAppState(ctx); err != nil {
			return err
		}
		ctx = context.WithValue(ctx, appManagementContextKey{}, true)
		if err := s.require(ctx, actor, key); err != nil {
			return err
		}
		changed, err := fn(ctx)
		if err != nil {
			return err
		}
		if !changed {
			return nil
		}
		return s.state.BumpAppState(ctx)
	})
}

func (s *AppPermissionsService) record(ctx context.Context, actor api.AppPermissionActor, typ audit.EventType, metadata map[string]any) error {
	if s.config.Audit == nil {
		return nil
	}
	e := audit.NewEvent(typ, audit.WithActor(actor.UserID), audit.WithSession(actor.SessionID))
	e.Success = true
	e.Metadata = metadata
	return s.config.Audit.Record(ctx, e)
}

// LibraryPermissionCatalog exposes a defensive copy without accessing storage.
func (s *AppPermissionsService) LibraryPermissionCatalog() []domain.AppLibraryPermissionDefinition {
	return AppLibraryPermissionCatalog()
}

// ListEffectivePermissions is informational; current backend checks remain mandatory.
func (s *AppPermissionsService) ListEffectivePermissions(ctx context.Context, input api.ListAppEffectivePermissionsInput) (*api.AppAccess, error) {
	if input.UserID != "" {
		if err := validateAppID(input.UserID); err != nil {
			return nil, err
		}
	}
	target := input.UserID
	if target == "" {
		target = input.Actor.UserID
	}
	actor, actorRole, err := s.current(ctx, input.Actor.UserID)
	if err != nil {
		return nil, err
	}
	if err := s.assurance(ctx, input.Actor, actor, actorRole, true); err != nil {
		return nil, err
	}
	if target != input.Actor.UserID {
		if err := s.require(ctx, input.Actor, "goauth.app.roles.read"); err != nil {
			return nil, err
		}
		if missing, err := s.users.GetByID(ctx, target); err != nil {
			return nil, fmt.Errorf("loading target account: %w", err)
		} else if missing == nil {
			return nil, domain.ErrUserNotFound
		}
	}
	user, role, err := s.current(ctx, target)
	if err != nil {
		return nil, err
	}
	keys, err := s.permissions.RolePermissionKeys(ctx, role.ID)
	if err != nil {
		return nil, err
	}
	if role.IsAdmin() {
		keys, err = s.permissions.EnabledPermissionKeys(ctx)
		if err != nil {
			return nil, err
		}
	}
	keys = s.roleKeys(role, keys)
	revision, err := s.state.AppStateRevision(ctx)
	if err != nil {
		return nil, err
	}
	return &api.AppAccess{Role: *role, IsFullAccess: role.IsAdmin(), PermissionKeys: keys, AssignmentRevision: user.AppRoleAssignmentRevision, Revision: revision}, nil
}

func (s *AppPermissionsService) registeredKeys(keys []string) []string {
	out := []string{}
	for _, key := range keys {
		if _, ok := s.config.Catalog.Lookup(permission.ScopeApp, key); ok {
			out = append(out, key)
		}
	}
	return out
}

// roleKeys excludes both undeclared and forbidden legacy baseline grants.
func (s *AppPermissionsService) roleKeys(role *domain.AppRole, keys []string) []string {
	keys = s.registeredKeys(keys)
	if role.SystemKey != nil && *role.SystemKey == "user" {
		keys = slices.DeleteFunc(keys, func(key string) bool {
			return !permissioncatalog.DefaultRoleAllowed(permissioncatalog.Definition{Scope: permission.ScopeApp, Key: key}, permissioncatalog.RoleAppUser)
		})
	}
	return keys
}
