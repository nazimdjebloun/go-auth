package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/port"
)

type defaultTokenGen struct{}

// Generate returns a random organization invitation token.
func (g *defaultTokenGen) Generate() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// OrgInviteService manages organization invitations.
type OrgInviteService struct {
	orgPermissions *OrgPermissionsService
	orgInvites     storage.OrgInviteRepository
	orgs           storage.OrgRepository
	users          storage.UserRepository
	txManager      storage.TxManager
	gen            storage.TokenGenerator
	mailer         port.Mailer
	templates      port.TemplateProvider
	maxOrgs        int
	inviteTTL      time.Duration
	baseURL        string
	appName        string
	log            *slog.Logger
	audit          AuditPublisher
}

// OrgInviteServiceConfig configures organization invitations.
type OrgInviteServiceConfig struct {
	OrgPermissions   *OrgPermissionsService
	MaxOrgsPerUser   int
	InviteTTL        time.Duration
	BaseURL          string
	AppName          string
	TemplateProvider port.TemplateProvider
	URLValidator     *port.URLValidator
	Logger           *slog.Logger
	Audit            AuditPublisher
}

// NewOrgInviteService returns an organization invitation service.
func NewOrgInviteService(
	orgInvites storage.OrgInviteRepository,
	orgs storage.OrgRepository,
	users storage.UserRepository,
	txManager storage.TxManager,
	gen storage.TokenGenerator,
	mailer port.Mailer,
	cfg OrgInviteServiceConfig,
) *OrgInviteService {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if gen == nil {
		gen = &defaultTokenGen{}
	}
	if cfg.AppName == "" {
		cfg.AppName = "App"
	}
	resolvedMaxOrgs := resolveMaxOrgsPerUser(cfg.MaxOrgsPerUser)
	return &OrgInviteService{
		orgInvites:     orgInvites,
		orgPermissions: cfg.OrgPermissions,
		orgs:           orgs,
		users:          users,
		txManager:      txManager,
		gen:            gen,
		mailer:         mailer,
		templates:      resolveTemplates(cfg.TemplateProvider, cfg.URLValidator),
		maxOrgs:        resolvedMaxOrgs,
		inviteTTL:      cfg.InviteTTL,
		baseURL:        cfg.BaseURL,
		appName:        cfg.AppName,
		log:            cfg.Logger,
		audit:          cfg.Audit,
	}
}

// requireRole verifies actorID is a member of orgID with at least min role.
// See OrgService.requireRole for the rationale — the same defense-in-depth
// applies here: HTTP middleware pre-checks this, this is the real authority.
func (s *OrgInviteService) requireRole(ctx context.Context, orgID, actorID string, minimumRole domain.OrgRole) error {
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

// ─── Input types ────────────────────────────────────────────────────

// ─── CreateOrgInvite ────────────────────────────────────────────────

// CreateOrgInvite creates an organization invitation.
func (s *OrgInviteService) CreateOrgInvite(ctx context.Context, input api.CreateOrgInviteInput) (*domain.OrgInvite, error) {
	// Accepting compares this address with the accepting account's, so it
	// must be stored in the same canonical form.
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return nil, err
	}
	input.Email = email
	if s.orgPermissions != nil {
		return s.createPermissionInvite(ctx, input)
	}
	if !input.Role.IsValid() {
		return nil, domain.ErrInvalidOrgRole
	}

	if s.inviteTTL <= 0 {
		return nil, errors.New("create org invite: organization invites are not configured (invite TTL is zero)")
	}

	actor, err := s.orgs.GetMembership(ctx, input.OrgID, input.InvitedBy)
	if err != nil {
		s.log.Error("failed to get actor membership for org invite", "err", err, "org_id", input.OrgID, "invited_by", input.InvitedBy)
		return nil, err
	}
	if actor == nil || actor.Role.Weight() < domain.OrgRoleAdmin.Weight() {
		return nil, domain.ErrOrgForbidden
	}

	// Inviting someone directly as Owner grants the org's highest privilege
	// level; only an existing Owner may do that. Admins (allowed to create
	// Member/Admin invites by the check above) must not be able to hand out
	// ownership.
	if input.Role == domain.OrgRoleOwner && actor.Role != domain.OrgRoleOwner {
		return nil, domain.ErrOrgForbidden
	}

	if s.mailer == nil {
		return nil, domain.ErrEmailNotConfigured
	}

	raw, err := s.gen.Generate()
	if err != nil {
		s.log.Error("failed to generate org invite code", "err", err)
		return nil, domain.ErrInternal
	}

	now := time.Now().UTC()
	invite := &domain.OrgInvite{
		ID:        generateID(),
		OrgID:     input.OrgID,
		Email:     strings.ToLower(strings.TrimSpace(input.Email)),
		Role:      input.Role,
		CodeHash:  hashToken(raw),
		RawCode:   raw,
		InvitedBy: input.InvitedBy,
		ExpiresAt: now.Add(s.inviteTTL),
		CreatedAt: now,
	}

	if err := s.withFixedInviteMutation(ctx, func(ctx context.Context) error {
		if err := s.requireFixedInviteAuthority(ctx, input.OrgID, input.InvitedBy, input.Role); err != nil {
			return err
		}
		return s.orgInvites.Create(ctx, invite)
	}); err != nil {
		s.log.Error("failed to create org invite", "err", err, "org_id", input.OrgID)
		return nil, err
	}

	if err := s.sendOrgInviteEmail(ctx, invite); err != nil {
		s.log.Error("failed to send org invite email", "err", err, "invite_id", invite.ID)
		return nil, domain.ErrEmailFailed
	}

	s.log.Info("org invite created", "org_id", input.OrgID, "role", input.Role, "invited_by", input.InvitedBy)
	return invite, nil
}

// ─── AcceptInvite ───────────────────────────────────────────────────

// AcceptInvite accepts an organization invitation.
func (s *OrgInviteService) AcceptInvite(ctx context.Context, input api.AcceptOrgInviteInput) error {
	user, err := s.users.GetByID(ctx, input.UserID)
	if err != nil {
		return fmt.Errorf("accept invite: lookup: %w", err)
	}
	if user == nil {
		return domain.ErrForbidden
	}

	codeHash := hashToken(input.RawCode)
	invite, err := s.orgInvites.GetByCodeHash(ctx, codeHash)
	if err != nil {
		return fmt.Errorf("accept invite: lookup: %w", err)
	}
	if invite == nil {
		return domain.ErrOrgInviteExpired
	}

	if !strings.EqualFold(user.Email, invite.Email) {
		return domain.ErrOrgInviteEmailMismatch
	}

	if s.orgPermissions != nil {
		return s.acceptPermissionInvite(ctx, input, invite, codeHash)
	}
	err = s.withFixedInviteMutation(ctx, func(txCtx context.Context) error {
		current, err := s.users.GetByIDForUpdate(txCtx, input.UserID)
		if err != nil {
			return err
		}
		if current == nil || current.IsBanned {
			return domain.ErrForbidden
		}
		if !strings.EqualFold(current.Email, invite.Email) {
			return domain.ErrOrgInviteEmailMismatch
		}
		if err := s.requireFixedInviteAuthority(txCtx, invite.OrgID, invite.InvitedBy, invite.Role); err != nil {
			return err
		}
		// The claim asserts the exact code hash looked up above, not just
		// the invite ID: an admin resend rotates code_hash, so an old code
		// that was validated before the rotation must not redeem after it.
		claimed, err := s.orgInvites.ClaimInvite(txCtx, invite.ID, codeHash)
		if err != nil {
			return err
		}
		if !claimed {
			return domain.ErrOrgInviteExpired
		}

		if invite.Role == domain.OrgRoleOwner {
			if err := s.orgs.IncrementUserOrgOwnerCount(txCtx, input.UserID, s.maxOrgs); err != nil {
				return err
			}
			if err := s.orgs.IncrementOrgOwnerCount(txCtx, invite.OrgID); err != nil {
				return err
			}
		}

		if err := s.orgs.IncrementOrgMemberCount(txCtx, invite.OrgID, 10000); err != nil {
			return err
		}

		if err := s.orgs.AddMember(txCtx, &domain.OrgMember{
			OrgID:    invite.OrgID,
			UserID:   input.UserID,
			Role:     invite.Role,
			JoinedAt: time.Now().UTC(),
		}); err != nil {
			return err
		}
		// Inside the transaction: the record commits with the accepted
		// membership it describes.
		if s.audit != nil {
			if err := s.audit.Record(txCtx, audit.NewOrgEvent(audit.EventOrgMemberInvited, input.UserID, invite.OrgID, &input.UserID)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.log.Info("org invite accepted", "org_id", invite.OrgID, "user_id", input.UserID)
	return nil
}

// ─── ListOrgInvites ─────────────────────────────────────────────────

// orgInviteFilterFromInput builds the repository filter shared by
// ListOrgInvites and CountOrgInvites. limit is only meaningful for the list.
func orgInviteFilterFromInput(input api.ListOrgInvitesInput, limit int) storage.OrgInviteFilter {
	return storage.OrgInviteFilter{
		Role:           input.Role,
		Status:         input.Status,
		Search:         input.Search,
		OrderBy:        input.OrderBy,
		OrderDirection: input.OrderDirection,
		Offset:         input.Offset,
		Limit:          limit,
	}
}

// ListOrgInvites returns an organization's invitations.
func (s *OrgInviteService) ListOrgInvites(ctx context.Context, input api.ListOrgInvitesInput) (*api.ListOrgInvitesResult, error) {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgRead(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.invites.read", func(ctx context.Context) (*api.ListOrgInvitesResult, error) { return s.ListOrgInvites(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleAdmin); err != nil {
		return nil, err
	}
	limit, err := PageLimit(input.Offset, input.Limit)
	if err != nil {
		return nil, err
	}
	filter := orgInviteFilterFromInput(input, limit)
	filter.IncludeOrgRole = s.orgPermissions != nil
	invites, err := s.orgInvites.ListByOrgID(ctx, input.OrgID, filter)
	if err != nil {
		return nil, err
	}
	if invites == nil {
		invites = []domain.OrgInvite{}
	}
	return &api.ListOrgInvitesResult{Invites: invites, Limit: limit, Offset: input.Offset}, nil
}

// CountOrgInvites returns how many of the org's invites match the input's
// filters (pagination ignored). Split from ListOrgInvites so a paginated
// invite table doesn't run a COUNT(*) on every page.
func (s *OrgInviteService) CountOrgInvites(ctx context.Context, input api.ListOrgInvitesInput) (int, error) {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgRead(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.invites.read", func(ctx context.Context) (int, error) { return s.CountOrgInvites(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleAdmin); err != nil {
		return 0, err
	}
	return s.orgInvites.CountByOrgID(ctx, input.OrgID, orgInviteFilterFromInput(input, 0))
}

// ─── DeleteOrgInvite ────────────────────────────────────────────────

// DeleteOrgInvite deletes inviteID, which must belong to orgID — this also
// guards against an admin of one org deleting an invite that actually
// belongs to a different org by guessing/enumerating its ID.
func (s *OrgInviteService) DeleteOrgInvite(ctx context.Context, input api.DeleteOrgInviteInput) error {
	if s.orgPermissions != nil && !orgOperationAuthorized(ctx, input.OrgID) {
		return runOrgMutationVoid(ctx, s.orgPermissions, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), "goauth.org.invites.delete", func(ctx context.Context) error { return s.DeleteOrgInvite(ctx, input) })
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleAdmin); err != nil {
		return err
	}
	invite, err := s.orgInvites.GetByID(ctx, input.InviteID)
	if err != nil {
		s.log.Error("failed to get org invite for deletion", "err", err, "invite_id", input.InviteID)
		return err
	}
	if invite == nil || invite.OrgID != input.OrgID {
		return domain.ErrInviteNotFound
	}
	if err := s.orgInvites.Delete(ctx, input.InviteID); err != nil {
		s.log.Error("failed to delete org invite", "err", err, "invite_id", input.InviteID)
		return err
	}
	if s.orgPermissions != nil {
		return s.orgPermissions.record(ctx, orgActor(input.OrgID, input.ActorID, input.ActorSessionID), audit.EventOrgInviteDeleted, map[string]any{"inviteId": input.InviteID})
	}
	s.log.Info("org invite deleted", "invite_id", input.InviteID)
	return nil
}

// ─── ResendOrgInviteEmail ───────────────────────────────────────────

// ResendOrgInviteEmail resends inviteID, which must belong to orgID — same
// cross-org guard as DeleteOrgInvite.
func (s *OrgInviteService) ResendOrgInviteEmail(ctx context.Context, input api.ResendOrgInviteEmailInput) error {
	if s.orgPermissions != nil {
		return s.resendPermissionInvite(ctx, input)
	}

	if err := s.requireRole(ctx, input.OrgID, input.ActorID, domain.OrgRoleAdmin); err != nil {
		return err
	}
	invite, err := s.orgInvites.GetByID(ctx, input.InviteID)
	if err != nil {
		s.log.Error("failed to get org invite for resend", "err", err, "invite_id", input.InviteID)
		return err
	}
	if invite == nil || invite.OrgID != input.OrgID {
		return domain.ErrInviteNotFound
	}

	if s.mailer == nil {
		return domain.ErrEmailNotConfigured
	}

	raw, err := s.gen.Generate()
	if err != nil {
		s.log.Error("failed to generate org invite code", "err", err, "invite_id", input.InviteID)
		return domain.ErrInternal
	}

	if err := s.withFixedInviteMutation(ctx, func(ctx context.Context) error {
		// Re-read after acquiring the guard; no decision from the preflight
		// lookup may renew a delegation after its issuer lost authority.
		current, err := s.orgInvites.GetByID(ctx, input.InviteID)
		if err != nil {
			return err
		}
		if current == nil || current.OrgID != input.OrgID {
			return domain.ErrInviteNotFound
		}
		// Both checks use the account guard to serialize opposing membership
		// changes, even when the two memberships have different IDs.
		if err := s.requireFixedInviteAuthority(ctx, input.OrgID, input.ActorID, current.Role); err != nil {
			return err
		}
		if err := s.requireFixedInviteAuthority(ctx, input.OrgID, current.InvitedBy, current.Role); err != nil {
			return err
		}
		updated := *current
		updated.CodeHash = hashToken(raw)
		updated.RawCode = raw
		updated.ExpiresAt = time.Now().UTC().Add(s.inviteTTL)
		if err := s.orgInvites.Update(ctx, &updated); err != nil {
			return err
		}
		invite = &updated
		return nil
	}); err != nil {
		s.log.Error("failed to update org invite for resend", "err", err, "invite_id", input.InviteID)
		return err
	}

	if err := s.sendOrgInviteEmail(ctx, invite); err != nil {
		s.log.Error("failed to resend org invite email", "err", err, "invite_id", input.InviteID)
		return domain.ErrEmailFailed
	}

	s.log.Info("org invite resent", "invite_id", input.InviteID)
	return nil
}

// ─── sendOrgInviteEmail ─────────────────────────────────────────────

func (s *OrgInviteService) sendOrgInviteEmail(ctx context.Context, invite *domain.OrgInvite) error {
	if s.mailer == nil {
		return nil
	}
	url := s.baseURL + "/invite?token=" + invite.RawCode
	org, _ := s.orgs.GetByID(ctx, invite.OrgID)
	orgName := "an organization"
	if org != nil {
		orgName = org.Name
	}
	tplData := port.OrgInviteData{
		AppName:   s.appName,
		OrgName:   orgName,
		InviteURL: url,
		ExpiresIn: s.inviteTTL,
	}
	result, err := s.templates.Render(tplData)
	if err != nil {
		return fmt.Errorf("render org invite template: %w", err)
	}
	return s.mailer.Send(ctx, newMessage(invite.Email, result, tplData))
}
