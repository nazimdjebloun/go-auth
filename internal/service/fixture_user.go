package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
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
	if admin {
		return s.SeedAdministrator(ctx, user, true)
	}
	revision, err := s.state.AppStateRevision(ctx)
	if err != nil {
		return err
	}
	if revision == 0 {
		return s.users.Create(ctx, user)
	}
	return s.tx.WithTx(ctx, func(ctx context.Context) error {
		if err := s.users.Create(ctx, user); err != nil {
			return err
		}
		return s.AssignBaseline(ctx, user)
	})
}
