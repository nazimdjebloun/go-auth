package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// SeedAdmin creates a verified administrator. There is no HTTP route for it:
// every admin route needs an administrator already, so the first one comes
// from the application's own code, such as a "seed-admin" command in its
// binary.
//
// The password must satisfy the configured policy and is hashed with this
// instance's hasher and pepper. With app permissions, the first administrator
// initializes them and later ones get the admin role. Without Force it returns
// domain.ErrAdminExists when an administrator exists, so it is safe to run on
// every deployment. It sends no mail.
func (s *AuthService) SeedAdmin(ctx context.Context, input api.SeedAdminInput) (*domain.User, error) {
	if s.config.PasswordAuthenticationDisabled {
		return nil, domain.ErrSignInMethodDisabled
	}
	email := strings.TrimSpace(strings.ToLower(input.Email))
	if err := validateEmail(email); err != nil {
		return nil, err
	}
	if err := s.config.PasswordPolicy.Validate(input.Password); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name, _, _ = strings.Cut(email, "@")
	}
	hash, pepperVersion, err := hashPassword(s.hasher, input.Password)
	if err != nil {
		s.log.Error("failed to hash password", "err", err)
		return nil, passwordHashError(err)
	}
	now := time.Now().UTC()
	user := &domain.User{
		ID:                    uuid.NewString(),
		Email:                 email,
		PasswordHash:          &hash,
		PasswordPepperVersion: pepperVersion,
		Name:                  name,
		Role:                  domain.RoleAdmin,
		IsVerified:            true,
		VerifiedAt:            &now,
		TwoFactorEnabled:      s.config.DefaultTwoFactorEnabled,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	err = s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
		if s.config.AppPermissions != nil {
			if err := s.config.AppPermissions.SeedAdministrator(ctx, user, input.Force); err != nil {
				return err
			}
		} else {
			if !input.Force {
				role := domain.RoleAdmin
				admins, err := s.users.Count(ctx, storage.UserFilter{Role: &role})
				if err != nil {
					return err
				}
				if admins > 0 {
					return domain.ErrAdminExists
				}
			}
			if err := s.users.Create(ctx, user); err != nil {
				return err
			}
		}
		if s.audit == nil {
			return nil
		}
		e := audit.NewEvent(audit.EventAdminUserCreated, audit.WithActor(user.ID))
		e.Success = true
		e.Metadata = map[string]any{"source": "seed"}
		if user.AppRoleID != nil {
			e.Metadata["roleId"] = *user.AppRoleID
		}
		return s.audit.Record(ctx, e)
	})
	if errors.Is(err, storage.ErrDuplicateKey) {
		return nil, domain.ErrEmailExists
	}
	if err != nil {
		return nil, err
	}
	s.log.Info("administrator seeded", "user_id", user.ID)
	return user, nil
}

// SeedAdministrator inserts user as an administrator. If app permissions are
// not initialized, user initializes them. Otherwise, it gets the protected
// admin role when force is set, and domain.ErrAdminExists when it is not.
// SeedAdmin, goauthtest and the goauth CLI share it.
func (s *AppPermissionsService) SeedAdministrator(ctx context.Context, user *domain.User, force bool) error {
	return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
		revision, err := s.state.AppStateRevision(ctx)
		if err != nil {
			return err
		}
		if revision == 0 {
			if err := s.users.Create(ctx, user); err != nil {
				return err
			}
			if err := s.Initialize(ctx, api.InitializeAppPermissionsInput{AdministratorUserID: user.ID}); err != nil {
				return err
			}
			stored, err := s.users.GetByIDForUpdate(ctx, user.ID)
			if err != nil {
				return err
			}
			*user = *stored
			return nil
		}
		if !force {
			return domain.ErrAdminExists
		}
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

// adminRole finds the protected administrator role by its system key.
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
