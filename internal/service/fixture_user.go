package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// FixtureUser describes an account that the goauthtest package stores for a
// test.
type FixtureUser struct {
	Email    string
	Name     string
	Password string
	Verified bool
	Admin    bool
}

// CreateFixtureUser stores an account directly, the way the seed-admin command
// does. It applies no registration, password or verification policy and sends
// no mail. It records no audit event, because a test fixture is not an action
// anyone took. The password is hashed with this instance's hasher, so a
// password sign-in works.
//
// With app permissions, the account gets the role registration would give it:
// the default role once app permissions are initialized, and none before. An
// administrator initializes app permissions if no one has yet, and otherwise
// gets the admin role.
func (s *AuthService) CreateFixtureUser(ctx context.Context, f FixtureUser) (*domain.User, error) {
	email := strings.TrimSpace(strings.ToLower(f.Email))
	if err := validateEmail(email); err != nil {
		return nil, err
	}
	hash, pepperVersion, err := hashPassword(s.hasher, f.Password)
	if err != nil {
		return nil, passwordHashError(err)
	}
	now := time.Now().UTC()
	user := &domain.User{
		ID:                    uuid.NewString(),
		Email:                 email,
		PasswordHash:          &hash,
		PasswordPepperVersion: pepperVersion,
		Name:                  strings.TrimSpace(f.Name),
		Role:                  domain.RoleUser,
		IsVerified:            f.Verified,
		TwoFactorEnabled:      s.config.DefaultTwoFactorEnabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if f.Verified {
		user.VerifiedAt = &now
	}
	if f.Admin {
		user.Role = domain.RoleAdmin
	}
	if s.config.AppPermissions != nil {
		err = s.config.AppPermissions.createFixtureUser(ctx, user, f.Admin)
	} else {
		err = s.users.Create(ctx, user)
	}
	if errors.Is(err, storage.ErrDuplicateKey) {
		return nil, domain.ErrEmailExists
	}
	if err != nil {
		return nil, err
	}
	return user, nil
}

// createFixtureUser inserts user and gives it the app role described on
// CreateFixtureUser.
func (s *AppPermissionsService) createFixtureUser(ctx context.Context, user *domain.User, admin bool) error {
	revision, err := s.state.AppStateRevision(ctx)
	if err != nil {
		return err
	}
	if revision == 0 {
		if err := s.users.Create(ctx, user); err != nil {
			return err
		}
		if !admin {
			return nil
		}
		if err := s.Initialize(ctx, api.InitializeAppPermissionsInput{AdministratorUserID: user.ID}); err != nil {
			return err
		}
		stored, err := s.users.GetByID(ctx, user.ID)
		if err != nil {
			return err
		}
		*user = *stored
		return nil
	}
	if !admin {
		return s.tx.WithTx(ctx, func(ctx context.Context) error {
			if err := s.users.Create(ctx, user); err != nil {
				return err
			}
			return s.AssignBaseline(ctx, user)
		})
	}
	return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
		if err := s.state.LockAppState(ctx); err != nil {
			return err
		}
		role, err := s.adminRole(ctx)
		if err != nil {
			return err
		}
		if err := s.users.Create(ctx, user); err != nil {
			return err
		}
		changed, err := s.roles.SetUserAppRole(ctx, user.ID, role.ID, 0, user.UpdatedAt)
		if err != nil {
			return err
		}
		if !changed {
			return domain.ErrAppAuthorizationConflict
		}
		user.AppRoleID, user.AppRoleAssignmentRevision = &role.ID, 1
		return s.state.BumpAppState(ctx)
	})
}

// adminRole finds the protected administrator role by its system key, since
// its slug may have been renamed.
func (s *AppPermissionsService) adminRole(ctx context.Context) (*domain.AppRole, error) {
	const page = 100
	for offset := 0; ; offset += page {
		roles, err := s.roles.ListAppRoles(ctx, page, offset)
		if err != nil {
			return nil, err
		}
		for i := range roles {
			if roles[i].IsAdmin() {
				return &roles[i], nil
			}
		}
		if len(roles) < page {
			return nil, domain.ErrAppRoleNotFound
		}
	}
}
