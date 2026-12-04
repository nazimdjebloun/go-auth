package service

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// OrgService manages organizations and memberships.
type OrgService struct {
	appPermissions  *AppPermissionsService
	orgPermissions  *OrgPermissionsService
	roleAssignments storage.OrgMemberRoleStore
	orgs            storage.OrgRepository
	users           storage.UserRepository
	sessions        storage.ActiveOrgSessionStore
	txManager       storage.TxManager
	maxOrgs         int
	log             *slog.Logger
	audit           AuditPublisher
}

// OrgServiceConfig configures organization limits.
type OrgServiceConfig struct {
	AppPermissions  *AppPermissionsService
	OrgPermissions  *OrgPermissionsService
	RoleAssignments storage.OrgMemberRoleStore
	MaxOrgsPerUser  int
	Logger          *slog.Logger
	Audit           AuditPublisher
}

// NewOrgService returns an organization service.
func NewOrgService(
	orgs storage.OrgRepository,
	users storage.UserRepository,
	sessions storage.ActiveOrgSessionStore,
	txManager storage.TxManager,
	cfg OrgServiceConfig,
) *OrgService {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	resolvedMaxOrgs := resolveMaxOrgsPerUser(cfg.MaxOrgsPerUser)
	if cfg.RoleAssignments == nil && cfg.OrgPermissions != nil {
		cfg.RoleAssignments = cfg.OrgPermissions.roles
	}
	return &OrgService{
		appPermissions:  cfg.AppPermissions,
		orgPermissions:  cfg.OrgPermissions,
		roleAssignments: cfg.RoleAssignments,
		orgs:            orgs,
		users:           users,
		sessions:        sessions,
		txManager:       txManager,
		maxOrgs:         resolvedMaxOrgs,
		log:             cfg.Logger,
		audit:           cfg.Audit,
	}
}

// guardAndIncrementOwnerCount atomically checks and increments a user's
// org_owner_count against the resolved MaxOrgsPerUser cap.
func (s *OrgService) guardAndIncrementOwnerCount(ctx context.Context, userID string) error {
	return s.orgs.IncrementUserOrgOwnerCount(ctx, userID, s.maxOrgs)
}

// requireRole verifies actorID is a member of orgID with at least min role.
// It mirrors httpmw.RequireOrgMember + httpmw.RequireOrgRole so the
// same authorization is enforced whether a call arrives over HTTP (already
// pre-checked by that middleware) or directly through this service — this is
// the actual authority, the HTTP middleware is only a fast-fail pre-check.
func (s *OrgService) requireRole(ctx context.Context, orgID, actorID string, minimumRole domain.OrgRole) error {
	if orgOperationAuthorized(ctx, orgID) {
		return nil
	}
	if actorID == "" {
		return domain.ErrForbidden
	}
	m, err := s.orgs.GetMembership(ctx, orgID, actorID)
	if err != nil {
		return err
	}
	if m == nil {
		return domain.ErrOrgMemberNotFound
	}
	if m.Role.Weight() < minimumRole.Weight() {
		return domain.ErrOrgForbidden
	}
	return nil
}

// CreateOrg creates an organization.
func (s *OrgService) CreateOrg(ctx context.Context, input api.CreateOrgInput) (*domain.Organization, error) {
	slug, err := normalizeOrgSlug(input.Slug)
	if err != nil {
		return nil, err
	}
	name, err := normalizeOrgName(input.Name)
	if err != nil {
		return nil, err
	}
	input.Slug, input.Name = slug, name

	var org *domain.Organization
	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.guardAndIncrementOwnerCount(txCtx, input.OwnerID); err != nil {
			s.log.Warn("org owner limit reached", "user_id", input.OwnerID)
			return err
		}

		existing, err := s.orgs.GetBySlug(txCtx, input.Slug)
		if err != nil {
			return err
		}
		if existing != nil {
			s.log.Warn("org slug conflict", "slug", input.Slug)
			return domain.ErrOrgSlugExists
		}

		now := time.Now().UTC()
		org = &domain.Organization{
			ID:          generateID(),
			Name:        input.Name,
			Slug:        input.Slug,
			CreatedBy:   &input.OwnerID,
			OwnerCount:  1,
			MemberCount: 1,
			Metadata:    make(map[string]interface{}),
			CreatedAt:   now,
			UpdatedAt:   now,
		}

		if err := s.orgs.Create(txCtx, org); err != nil {
			if errors.Is(err, storage.ErrDuplicateKey) {
				// The GetBySlug check above lost a race — another request
				// created this slug between the check and this Create.
				return domain.ErrOrgSlugExists
			}
			return err
		}

		if err := s.orgs.AddMember(txCtx, &domain.OrgMember{
			OrgID:    org.ID,
			UserID:   input.OwnerID,
			Role:     domain.OrgRoleOwner,
			JoinedAt: now,
		}); err != nil {
			return err
		}

		if s.orgPermissions != nil {
			if err := s.orgPermissions.initializeNew(txCtx, api.OrgPermissionActor{OrgID: org.ID, UserID: input.OwnerID}); err != nil {
				return err
			}
		}

		// Inside the transaction: the record commits with the org and its
		// owner membership.
		if s.audit != nil {
			if err := s.audit.Record(txCtx, audit.NewOrgEvent(audit.EventOrgCreated, input.OwnerID, org.ID, nil)); err != nil {
				return err
			}
		}
		return nil
	})

	if err != nil {
		return nil, err
	}
	s.log.Info("org created", "org_id", org.ID, "slug", org.Slug, "owner_id", input.OwnerID)
	return org, nil
}

// GetByID returns an organization by ID.
func (s *OrgService) GetByID(ctx context.Context, input api.GetOrgInput) (*domain.Organization, error) {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgRead(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.organization.read", func(ctx context.Context) (*domain.Organization, error) { return s.GetByID(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleMember); err != nil {
		return nil, err
	}
	org, err := s.orgs.GetByID(ctx, input.OrgID)
	if err != nil {
		s.log.Error("failed to get org by id", "err", err, "org_id", input.OrgID)
		return nil, err
	}
	if org == nil {
		return nil, domain.ErrOrgNotFound
	}
	return org, nil
}

// GetBySlug returns an organization by slug.
func (s *OrgService) GetBySlug(ctx context.Context, input api.GetOrgBySlugInput) (*domain.Organization, error) {
	org, err := s.orgs.GetBySlug(ctx, input.Slug)
	if err != nil {
		s.log.Error("failed to get org by slug", "err", err, "slug", input.Slug)
		return nil, err
	}
	if org == nil {
		return nil, domain.ErrOrgNotFound
	}
	if s.orgPermissions != nil {
		if err := s.orgPermissions.require(ctx, orgActor(org.ID, input.ActorID, input.ActorSessionID), "goauth.org.organization.read"); err != nil {
			return nil, err
		}
		return org, nil
	}
	if err := s.requireRole(ctx, org.ID, input.ActorID, domain.OrgRoleMember); err != nil {
		return nil, err
	}
	return org, nil
}

// UpdateOrg changes an organization.
func (s *OrgService) UpdateOrg(ctx context.Context, input api.UpdateOrgInput) (*domain.Organization, error) {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgMutation(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.organization.update", func(ctx context.Context) (*domain.Organization, error) { return s.UpdateOrg(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleAdmin); err != nil {
		return nil, err
	}
	org, err := s.orgs.GetByID(ctx, input.OrgID)
	if err != nil {
		s.log.Error("failed to get org for update", "err", err, "org_id", input.OrgID)
		return nil, err
	}
	if org == nil {
		return nil, domain.ErrOrgNotFound
	}

	// An unchanged value is not revalidated, so an org created before these
	// rules existed can still be updated by a client that sends every field.
	if input.Slug != nil && *input.Slug != org.Slug {
		slug, err := normalizeOrgSlug(*input.Slug)
		if err != nil {
			return nil, err
		}
		if slug != org.Slug {
			existing, err := s.orgs.GetBySlug(ctx, slug)
			if err != nil {
				s.log.Error("failed to check slug conflict", "err", err, "slug", slug)
				return nil, err
			}
			if existing != nil {
				return nil, domain.ErrOrgSlugExists
			}
			org.Slug = slug
		}
	}
	if input.Name != nil && *input.Name != org.Name {
		name, err := normalizeOrgName(*input.Name)
		if err != nil {
			return nil, err
		}
		org.Name = name
	}

	org.UpdatedAt = time.Now().UTC()
	if err := s.orgs.Update(ctx, org); err != nil {
		s.log.Error("failed to update org", "err", err, "org_id", input.OrgID)
		return nil, err
	}
	s.log.Info("org updated", "org_id", org.ID, "slug", org.Slug)
	return org, nil
}

// deleteOrgTx does the actual work of deleting orgID — fetch, invariant
// upkeep, cascade, delete — with no authorization check of its own. Callers
// (DeleteOrg for self-service, AdminDeleteOrg for a platform override) each
// do their own auth check and publish their own audit event, so the two
// paths stay distinguishable in the audit log even though they share this
// body. Returns the deleted org (fetched before the delete) so callers can
// snapshot its name/slug into their audit event — the row won't exist to
// look it up afterward.
func (s *OrgService) deleteOrgTx(ctx context.Context, orgID string, record func(txCtx context.Context, org *domain.Organization) error) (*domain.Organization, error) {
	org, err := s.orgs.GetByID(ctx, orgID)
	if err != nil {
		s.log.Error("failed to get org for deletion", "err", err, "org_id", orgID)
		return nil, err
	}
	if org == nil {
		return nil, domain.ErrOrgNotFound
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if err := s.orgs.DecrementOwnerCountForOrgOwners(txCtx, orgID); err != nil {
			return err
		}
		if err := s.sessions.ClearActiveOrgForAllMembers(txCtx, orgID); err != nil {
			return err
		}
		// The delete is the arbiter, like the membership writes in
		// removeMemberTx/updateMemberRoleTx: a concurrent delete that
		// already removed the row matches zero rows here, and this
		// transaction rolls back its owner-count upkeep instead of
		// applying it a second time.
		deleted, err := s.orgs.Delete(txCtx, orgID)
		if err != nil {
			return err
		}
		if !deleted {
			return domain.ErrOrgNotFound
		}
		// Inside the transaction: the record commits with the deletion it
		// describes, so a crash cannot leave an org gone with no record.
		if record != nil {
			if err := record(txCtx, org); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.log.Error("failed to delete org", "err", err, "org_id", orgID)
		return nil, err
	}
	s.log.Info("org deleted", "org_id", orgID)
	return org, nil
}

// DeleteOrg deletes an organization.
func (s *OrgService) DeleteOrg(ctx context.Context, input api.DeleteOrgInput) error {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgMutationVoid(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.organization.delete", func(ctx context.Context) error { return s.DeleteOrg(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleOwner); err != nil {
		return err
	}
	_, err := s.deleteOrgTx(ctx, input.OrgID, func(txCtx context.Context, org *domain.Organization) error {
		if s.audit == nil {
			return nil
		}
		evt := audit.NewOrgEvent(audit.EventOrgDeleted, input.ActorID, input.OrgID, nil)
		evt.Metadata = map[string]any{"orgName": org.Name, "orgSlug": org.Slug}
		return s.audit.Record(txCtx, evt)
	})
	return err
}

// ListUserOrgs returns a user's organizations.
func (s *OrgService) ListUserOrgs(ctx context.Context, input api.ListUserOrgsInput) (*api.ListUserOrgsResult, error) {
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, err
	}
	orgs, err := s.orgs.ListUserOrgs(ctx, input.UserID, storage.UserOrgFilter{
		Search:         input.Search,
		Role:           input.Role,
		OrderBy:        input.OrderBy,
		OrderDirection: input.OrderDirection,
		Offset:         input.Offset,
		Limit:          limit,
	})
	if err != nil {
		return nil, err
	}
	if orgs == nil {
		orgs = []domain.Organization{}
	}
	if s.orgPermissions != nil {
		// The listing answers "which orgs am I a member of", so membership
		// alone justifies id/name/slug. Organization-owned fields require the
		// target org's goauth.org.organization.read, checked per org because
		// roles differ per membership.
		for i := range orgs {
			err := s.orgPermissions.require(ctx, orgActor(orgs[i].ID, input.UserID, input.ActorSessionID), "goauth.org.organization.read")
			switch {
			case err == nil:
			case errors.Is(err, domain.ErrOrgForbidden), errors.Is(err, domain.ErrOrgPermissionsNotInitialized):
				// Fail closed on the org-owned fields only: a banned actor,
				// a missing grant or an org that has not initialized
				// permissions hides metadata/createdBy but must not break
				// the membership list the caller is already entitled to.
				orgs[i].Metadata = nil
				orgs[i].CreatedBy = nil
			default:
				return nil, err
			}
		}
	}
	return &api.ListUserOrgsResult{Orgs: orgs, Limit: limit, Offset: input.Offset}, nil
}

// GetMembership returns a user's organization membership.
func (s *OrgService) GetMembership(ctx context.Context, input api.GetOrgMembershipInput) (*domain.OrgMember, error) {
	m, err := s.orgs.GetMembership(ctx, input.OrgID, input.UserID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, domain.ErrOrgMemberNotFound
	}
	if s.orgPermissions != nil {
		role, revision, err := s.orgPermissions.roles.MemberRole(ctx, input.OrgID, input.UserID)
		if err != nil {
			return nil, err
		}
		if role == nil {
			role, err = s.orgPermissions.roles.RoleBySlug(ctx, input.OrgID, string(m.Role))
			if err != nil {
				return nil, err
			}
		}
		if role != nil {
			m.OrgRoleID = &role.ID
			m.OrgRoleAssignmentRevision = revision
		}
	}
	return m, nil
}

// AddMember adds input.UserID to input.OrgID. There is no direct HTTP route
// for it — invite acceptance adds members via the repository directly, in
// its own transaction, rather than calling this method — but it is an
// exported method on an exported service and reachable directly as
// auth.Services().Org.AddMember(...), so it enforces the same Admin-or-above
// requirement as the other org-mutating methods.
// addMemberTx does the actual work of adding userID to orgID with role —
// existence check, owner/member-count upkeep, insert — with no authorization
// check of its own. See deleteOrgTx's doc comment for why the tx body and
// the auth check are split across caller and helper.
func (s *OrgService) addMemberTx(ctx context.Context, orgID, userID string, role domain.OrgRole, record func(txCtx context.Context) error) error {
	membership, err := s.orgs.GetMembership(ctx, orgID, userID)
	if err != nil {
		s.log.Error("failed to check membership", "err", err, "org_id", orgID, "user_id", userID)
		return err
	}
	if membership != nil {
		return domain.ErrOrgMemberExists
	}

	err = s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if role == domain.OrgRoleOwner {
			if err := s.guardAndIncrementOwnerCount(txCtx, userID); err != nil {
				return err
			}
			if err := s.orgs.IncrementOrgOwnerCount(txCtx, orgID); err != nil {
				return err
			}
		}

		if err := s.orgs.IncrementOrgMemberCount(txCtx, orgID, 10000); err != nil {
			return err
		}

		if err := s.orgs.AddMember(txCtx, &domain.OrgMember{
			OrgID:    orgID,
			UserID:   userID,
			Role:     role,
			JoinedAt: time.Now().UTC(),
		}); err != nil {
			// Lost a same-member add race after the existence check above:
			// the unique constraint is the backstop, and the loser's
			// counter upkeep rolls back with it.
			if errors.Is(err, storage.ErrDuplicateKey) {
				return domain.ErrOrgMemberExists
			}
			return err
		}
		// Inside the transaction: the record commits with the membership.
		if record != nil {
			if err := record(txCtx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.log.Info("member added", "org_id", orgID, "user_id", userID, "role", role)
	return nil
}

// AddMember adds a member to an organization.
func (s *OrgService) AddMember(ctx context.Context, input api.AddMemberInput) error {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgMutationVoid(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.members.create", func(ctx context.Context) error { return s.AddMember(ctx, input) })
	}

	if !input.Role.IsValid() {
		return domain.ErrInvalidOrgRole
	}
	managementOrgID, hasManagementScope := ctx.Value(orgManagementContextKey{}).(string)
	if s.roleAssignments != nil && (!hasManagementScope || managementOrgID != input.OrgID) {
		// Match role changes and removals before locking the actor membership.
		// Non-owner inserts also lock users through their foreign-key checks.
		return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			return s.AddMember(context.WithValue(ctx, orgManagementContextKey{}, input.OrgID), input)
		})
	}
	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if s.orgPermissions != nil {
			if err := s.orgPermissions.authorizeFixedAssignment(txCtx, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), input.UserID, input.Role); err != nil {
				return err
			}
		}
		if input.ActorID == "" {
			return domain.ErrForbidden
		}
		actor, err := s.orgs.LockMembership(txCtx, input.OrgID, input.ActorID)
		if err != nil {
			return err
		}
		minimum := domain.OrgRoleAdmin
		if input.Role == domain.OrgRoleOwner {
			minimum = domain.OrgRoleOwner
		}
		if err := s.requireMemberMutation(txCtx, input.OrgID, actor, minimum); err != nil {
			return err
		}
		return s.addMemberTx(txCtx, input.OrgID, input.UserID, input.Role, func(txCtx context.Context) error {
			if s.audit == nil {
				return nil
			}
			return s.audit.Record(txCtx, audit.NewOrgEvent(audit.EventOrgMemberInvited, input.ActorID, input.OrgID, &input.UserID))
		})
	})
}

// RemoveMember removes input.UserID from input.OrgID. input.ActorID must
// either equal input.UserID (a member leaving on their own) or hold at
// least Admin. Removing another Owner requires Owner authority.
// removeMemberTx does the actual work of removing userID from orgID —
// lookup, owner/member-count upkeep, delete, active-org cleanup — with no
// authorization check of its own. See deleteOrgTx's doc comment for why the
// tx body and the auth check are split across caller and helper. Returns the
// removed member's role for the caller to log/audit.
func (s *OrgService) removeMemberTx(ctx context.Context, orgID, userID string, record func(txCtx context.Context, removedRole domain.OrgRole) error) (domain.OrgRole, error) {
	var removedRole domain.OrgRole
	err := s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		// The membership is read inside the transaction and the delete
		// below is conditional on the role read here — it runs FIRST, so
		// only the request that actually removes the row proceeds to the
		// counter upkeep. A concurrent removal or role change between this
		// read and the delete matches zero rows, and the transaction
		// aborts before any counter moves.
		member, err := s.orgs.GetMembership(txCtx, orgID, userID)
		if err != nil {
			s.log.Error("failed to get membership for removal", "err", err, "org_id", orgID, "user_id", userID)
			return err
		}
		if member == nil {
			return domain.ErrOrgMemberNotFound
		}

		// Snapshot the role before the conditional write below (see
		// updateMemberRoleTx): it is the role the delete asserts and the
		// counters are keyed to.
		removedRole = member.Role
		removed, err := s.orgs.RemoveMember(txCtx, orgID, userID, member.Role)
		if err != nil {
			return err
		}
		if !removed {
			return s.membershipRaceError(txCtx, orgID, userID, removedRole)
		}

		if removedRole == domain.OrgRoleOwner {
			if err := s.orgs.TryDecrementOrgOwnerCount(txCtx, orgID); err != nil {
				return err
			}
			if err := s.orgs.DecrementUserOrgOwnerCount(txCtx, userID); err != nil {
				return err
			}
		}

		if err := s.orgs.DecrementOrgMemberCount(txCtx, orgID); err != nil {
			return err
		}
		if err := s.sessions.ClearActiveOrgForUser(txCtx, userID, orgID); err != nil {
			return err
		}
		// Inside the transaction: the record commits with the removal.
		if record != nil {
			if err := record(txCtx, removedRole); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	s.log.Info("member removed", "org_id", orgID, "user_id", userID, "role", removedRole)
	return removedRole, nil
}

// membershipRaceError disambiguates a guarded membership write that matched
// zero rows: the membership either vanished concurrently (not found) or its
// role changed under the caller (conflict — refetching and retrying with the
// fresh role is safe, because the caller's transaction rolled back).
func (s *OrgService) membershipRaceError(txCtx context.Context, orgID, userID string, expectRole domain.OrgRole) error {
	current, err := s.orgs.GetMembership(txCtx, orgID, userID)
	if err != nil {
		return err
	}
	if current == nil {
		return domain.ErrOrgMemberNotFound
	}
	if current.Role != expectRole {
		return domain.ErrOrgMemberConflict
	}
	// Same role but the write still matched nothing: treat it as a lost race.
	return domain.ErrOrgMemberConflict
}

// RemoveMember removes a member from an organization.
func (s *OrgService) RemoveMember(ctx context.Context, input api.RemoveMemberInput) error {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) && input.ActorID == input.UserID {
		return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			if err := s.orgPermissions.state.LockOrg(ctx, input.OrgID); err != nil {
				return err
			}
			return s.RemoveMember(context.WithValue(ctx, orgOperationContextKey{}, input.OrgID), input)
		})
	}
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) && input.ActorID != input.UserID {
		return runOrgMutationVoid(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.members.remove", func(ctx context.Context) error { return s.RemoveMember(ctx, input) })
	}
	managementOrgID, hasManagementScope := ctx.Value(orgManagementContextKey{}).(string)
	if s.roleAssignments != nil && (!hasManagementScope || managementOrgID != input.OrgID) {
		// Fixed-role updates lock users before memberships even while granular
		// authorization is disabled. Removal must use the same order before
		// changing the user's owner count, or the two operations can deadlock.
		return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			return s.RemoveMember(context.WithValue(ctx, orgManagementContextKey{}, input.OrgID), input)
		})
	}

	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		actor, target, err := s.lockActorAndTarget(txCtx, input.OrgID, input.ActorID, input.UserID)
		if err != nil {
			return err
		}
		if target == nil {
			return domain.ErrOrgMemberNotFound
		}
		minimum := domain.OrgRoleMember
		if input.ActorID != input.UserID {
			minimum = domain.OrgRoleAdmin
			if target.Role == domain.OrgRoleOwner {
				minimum = domain.OrgRoleOwner
			}
		}
		if err := s.requireMemberMutation(txCtx, input.OrgID, actor, minimum); err != nil {
			return err
		}
		_, err = s.removeMemberTx(txCtx, input.OrgID, input.UserID, func(txCtx context.Context, _ domain.OrgRole) error {
			if s.audit == nil {
				return nil
			}
			return s.audit.Record(txCtx, audit.NewOrgEvent(audit.EventOrgMemberRemoved, input.ActorID, input.OrgID, &input.UserID))
		})
		return err
	})
}

// updateMemberRoleTx does the actual work of changing userID's role within
// orgID — lookup, no-op-if-unchanged, owner-count upkeep, update, active-org
// sync — with no authorization check of its own, including no
// owner-escalation guard (see UpdateMemberRole's doc comment for why that
// guard stays out of this shared helper). Returns the member's prior role
// (empty if no change was made) for the caller to log/audit.
func (s *OrgService) updateMemberRoleTx(ctx context.Context, orgID, userID string, newRole domain.OrgRole, record func(txCtx context.Context, oldRole domain.OrgRole, assignment map[string]any) error) (domain.OrgRole, error) {
	var oldRole domain.OrgRole
	err := s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		var assignment map[string]any
		// Like removeMemberTx, the membership is read inside the
		// transaction and the role update below is conditional on that
		// role — and it runs FIRST, so only the request that actually
		// changes the row proceeds to the counter upkeep.
		var member *domain.OrgMember
		var err error
		if s.roleAssignments != nil {
			// A caller's MySQL repeatable-read snapshot may predate the guard.
			// Reconciliation must use the current fixed classification too.
			member, err = s.orgs.LockMembership(txCtx, orgID, userID)
		} else {
			member, err = s.orgs.GetMembership(txCtx, orgID, userID)
		}
		if err != nil {
			s.log.Error("failed to get membership for role update", "err", err, "org_id", orgID, "user_id", userID)
			return err
		}
		if member == nil {
			return domain.ErrOrgMemberNotFound
		}
		if member.Role == newRole {
			if s.roleAssignments != nil {
				assignment, err = s.resetBuiltinAssignment(txCtx, orgID, userID, member.Role, newRole)
				if err != nil {
					return err
				}
				if assignment != nil {
					oldRole = member.Role
					if record != nil {
						return record(txCtx, oldRole, assignment)
					}
				}
				return nil
			}
			return nil
		}

		// Snapshot the pre-change role before the conditional write below:
		// repository implementations may hand out (and then mutate) the
		// stored struct rather than a copy, so member.Role must not be
		// re-read after this point.
		oldRole = member.Role

		updated, err := s.orgs.UpdateMemberRole(txCtx, orgID, userID, oldRole, newRole)
		if err != nil {
			return err
		}
		if !updated {
			// A concurrent request changed the same membership after this
			// transaction's read: if it landed exactly the requested role
			// this is an idempotent no-op, otherwise the caller must retry
			// against the fresh state.
			current, err := s.orgs.GetMembership(txCtx, orgID, userID)
			if err != nil {
				return err
			}
			if current == nil {
				return domain.ErrOrgMemberNotFound
			}
			if current.Role == newRole {
				oldRole = ""
				return nil
			}
			return domain.ErrOrgMemberConflict
		}

		if oldRole == domain.OrgRoleOwner {
			if err := s.orgs.TryDecrementOrgOwnerCount(txCtx, orgID); err != nil {
				return err
			}
			if err := s.orgs.DecrementUserOrgOwnerCount(txCtx, userID); err != nil {
				return err
			}
		}

		if newRole == domain.OrgRoleOwner {
			if err := s.guardAndIncrementOwnerCount(txCtx, userID); err != nil {
				return err
			}
			if err := s.orgs.IncrementOrgOwnerCount(txCtx, orgID); err != nil {
				return err
			}
		}

		if assignment, err = s.resetBuiltinAssignment(txCtx, orgID, userID, oldRole, newRole); err != nil {
			return err
		}

		if err := s.sessions.UpdateActiveOrgRoleForUser(txCtx, userID, orgID, newRole); err != nil {
			return err
		}
		// Inside the transaction: the record commits with the role change.
		// A no-op update (oldRole == "") records nothing here — the caller
		// treats it as "no change", so the closure is only invoked when a
		// role actually moved.
		if record != nil && oldRole != "" {
			if err := record(txCtx, oldRole, assignment); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if oldRole != "" {
		s.log.Info("member role updated", "org_id", orgID, "user_id", userID, "old_role", oldRole, "new_role", newRole)
	}
	return oldRole, nil
}

// UpdateMemberRole changes input.UserID's role within input.OrgID.
// Granting or revoking the Owner role is the highest-privilege action in an
// org and must itself be performed by an Owner — an Admin (who can
// otherwise manage Member/Admin transitions per RequireOrgRole at the HTTP
// layer) must not be able to self-escalate or hand Owner to someone else.
// This guard is deliberately kept out of updateMemberRoleTx — it protects
// against a same-org Admin abusing the self-service path, which doesn't
// apply to a platform admin acting via AdminUpdateMemberRole.
func (s *OrgService) UpdateMemberRole(ctx context.Context, input api.UpdateMemberRoleInput) error {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgMutationVoid(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.roles.assign", func(ctx context.Context) error { return s.UpdateMemberRole(ctx, input) })
	}
	managementOrgID, hasManagementScope := ctx.Value(orgManagementContextKey{}).(string)
	if s.roleAssignments != nil && (!hasManagementScope || managementOrgID != input.OrgID) {
		// Retained assignments share the enabled-mode user guard even when
		// authorization uses fixed roles, before locking any memberships.
		return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			return s.UpdateMemberRole(context.WithValue(ctx, orgManagementContextKey{}, input.OrgID), input)
		})
	}

	if !input.NewRole.IsValid() {
		return domain.ErrInvalidOrgRole
	}
	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		if s.orgPermissions != nil {
			if err := s.orgPermissions.authorizeFixedAssignment(txCtx, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), input.UserID, input.NewRole); err != nil {
				return err
			}
		}
		actor, target, err := s.lockActorAndTarget(txCtx, input.OrgID, input.ActorID, input.UserID)
		if err != nil {
			return err
		}
		if target == nil {
			return domain.ErrOrgMemberNotFound
		}
		minimum := domain.OrgRoleAdmin
		if input.NewRole == domain.OrgRoleOwner || target.Role == domain.OrgRoleOwner {
			minimum = domain.OrgRoleOwner
		}
		if err := s.requireMemberMutation(txCtx, input.OrgID, actor, minimum); err != nil {
			return err
		}
		_, err = s.updateMemberRoleTx(txCtx, input.OrgID, input.UserID, input.NewRole, func(txCtx context.Context, _ domain.OrgRole, assignment map[string]any) error {
			if s.audit == nil {
				return nil
			}
			evt := audit.NewOrgEvent(audit.EventOrgMemberRoleChanged, input.ActorID, input.OrgID, &input.UserID)
			evt.Metadata = assignment
			return s.audit.Record(txCtx, evt)
		})
		return err
	})
}

// LeaveOrg removes the current user from an organization.
func (s *OrgService) LeaveOrg(ctx context.Context, input api.LeaveOrgInput) error {
	return s.RemoveMember(ctx, api.RemoveMemberInput{OrgID: input.OrgID, UserID: input.UserID, ActorID: input.UserID})
}

// ListMembers returns an organization's members as fellow members see them:
// each membership with the member's api.MemberProfile, not the full account.
func (s *OrgService) ListMembers(ctx context.Context, input api.ListMembersInput) (*api.ListMembersResult, error) {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgRead(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.members.read", func(ctx context.Context) (*api.ListMembersResult, error) { return s.ListMembers(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleMember); err != nil {
		return nil, err
	}
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, err
	}
	members, err := s.orgs.ListMembers(ctx, input.OrgID, storage.OrgMemberFilter{
		Role:           input.Role,
		Search:         input.Search,
		OrderBy:        input.OrderBy,
		OrderDirection: input.OrderDirection,
		Offset:         input.Offset,
		Limit:          limit,
		IncludeOrgRole: s.orgPermissions != nil,
	})
	if err != nil {
		return nil, err
	}
	views := make([]api.OrgMemberView, len(members))
	for i, member := range members {
		views[i] = api.NewOrgMemberView(member)
	}
	return &api.ListMembersResult{Members: views, Limit: limit, Offset: input.Offset}, nil
}

// SetActiveOrg selects a session's active organization.
func (s *OrgService) SetActiveOrg(ctx context.Context, input api.SetActiveOrgInput) error {
	if s.orgPermissions != nil && ctx.Value(orgManagementContextKey{}) == nil {
		return s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			if err := s.orgPermissions.state.LockOrg(ctx, input.OrgID); err != nil {
				return err
			}
			return s.SetActiveOrg(context.WithValue(ctx, orgManagementContextKey{}, input.OrgID), input)
		})
	}

	return s.txManager.WithTx(ctx, func(txCtx context.Context) error {
		member, err := s.orgs.LockMembership(txCtx, input.OrgID, input.UserID)
		if err != nil {
			return err
		}
		if member == nil {
			return domain.ErrOrgMemberNotFound
		}
		return s.sessions.SetActiveOrg(txCtx, input.SessionID, input.OrgID, member.Role)
	})
}

// ClearActiveOrg clears a session's active organization.
func (s *OrgService) ClearActiveOrg(ctx context.Context, input api.ClearActiveOrgInput) error {
	return s.sessions.ClearActiveOrg(ctx, input.SessionID)
}

// maxOrgNameLength bounds an organization name in characters. The name is
// written into invite emails sent to any address the inviter types, so it is
// kept to something a person would call a name.
const maxOrgNameLength = 100

// organizationSlugPattern is a DNS label: 1 to 63 lowercase letters, digits and
// hyphens, not starting or ending with a hyphen. Slugs appear in URLs and
// are often used as subdomains.
var organizationSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// normalizeOrgSlug lowercases and trims raw, then requires a DNS label that
// is not reserved.
func normalizeOrgSlug(raw string) (string, error) {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if !organizationSlugPattern.MatchString(slug) {
		return "", domain.ErrInvalidSlug
	}
	if domain.ReservedOrgSlugs[slug] {
		return "", domain.ErrOrgSlugReserved
	}
	return slug, nil
}

// normalizeOrgName trims raw and requires 1 to maxOrgNameLength characters
// with no control or invisible formatting characters (a bidi override would
// let a name read differently in an invite email than it is stored).
func normalizeOrgName(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", domain.ErrInvalidName
	}
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > maxOrgNameLength {
		return "", domain.ErrInvalidName
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", domain.ErrInvalidName
		}
	}
	return name, nil
}
