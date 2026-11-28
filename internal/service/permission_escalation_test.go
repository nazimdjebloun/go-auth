package service

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
	"github.com/nazimdjebloun/go-auth/internal/token"
	"github.com/nazimdjebloun/go-auth/permission"
)

func TestPermissionBuiltinForbiddenGrants(t *testing.T) {
	t.Run("org admin and member", func(t *testing.T) {
		f := newOrgPermissionFixture(t)
		for _, slug := range []string{"admin", "member"} {
			for _, p := range permissioncatalog.Builtins() {
				if p.Scope != permission.ScopeOrg {
					continue
				}
				// Expectations are independent of the production policy helper.
				allowed := p.Key != "goauth.org.organization.delete"
				if slug == "member" {
					allowed = p.Key == "goauth.org.members.read" || p.Key == "goauth.org.organization.read"
				}
				t.Run(slug+"/"+p.Key, func(t *testing.T) {
					role, err := f.repo.RoleBySlug(t.Context(), f.owner.OrgID, slug)
					if err != nil {
						t.Fatal(err)
					}
					_, err = f.s.SetRolePermissions(t.Context(), api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: role.ID, ExpectedRevision: role.Revision, PermissionKeys: []string{p.Key}})
					if allowed && err != nil {
						t.Fatalf("allow-listed grant rejected: %v", err)
					}
					if !allowed && !errors.Is(err, domain.ErrOrgForbidden) {
						t.Fatalf("forbidden builtin grant accepted: %v", err)
					}
				})
			}
		}
		if _, err := f.s.CreateRole(t.Context(), api.CreateOrgRoleInput{Actor: f.owner, Slug: "delete-proxy", Name: "Delete proxy", PermissionKeys: []string{"goauth.org.organization.delete"}}); !errors.Is(err, domain.ErrOrgForbidden) {
			t.Fatalf("owner-only custom grant accepted: %v", err)
		}
	})
	t.Run("app user", func(t *testing.T) {
		f := newAppFixture(t)
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope != permission.ScopeApp {
				continue
			}
			t.Run(p.Key, func(t *testing.T) {
				role, err := f.repo.RoleBySlug(t.Context(), "user")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.s.SetRolePermissions(t.Context(), api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: role.ID, ExpectedRevision: role.Revision, PermissionKeys: []string{p.Key}}); !errors.Is(err, domain.ErrForbidden) {
					t.Fatalf("forbidden builtin grant accepted: %v", err)
				}
			})
		}
	})
}

func TestPermissionOrgEscalationPaths(t *testing.T) {
	f := newOrgPermissionFixture(t)
	ctx := t.Context()
	admin := f.member(t, domain.OrgRoleAdmin)
	member := f.member(t, domain.OrgRoleMember)
	p := f.permission(t, "org.projects.secret")
	adminRole, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	preset, err := f.repo.RoleGrantKeys(ctx, f.owner.OrgID, adminRole.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Give management authority explicitly, but not the secret business grant.
	adminRole, err = f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: adminRole.ID, ExpectedRevision: adminRole.Revision, PermissionKeys: append(preset, "goauth.org.roles.update", "goauth.org.roles.create")})
	if err != nil {
		t.Fatal(err)
	}
	ordinary := f.role(t, "ordinary")
	secret := f.role(t, "secret", p.Key)
	for _, test := range []struct {
		name string
		run  func() error
	}{
		{"edit own admin grants", func() error {
			_, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: admin, RoleID: adminRole.ID, ExpectedRevision: adminRole.Revision, PermissionKeys: append(slices.Clone(adminRole.PermissionKeys), p.Key)})
			return err
		}},
		{"grant unheld to member", func() error {
			r, _ := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
			_, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: admin, RoleID: r.ID, ExpectedRevision: r.Revision, PermissionKeys: []string{p.Key}})
			return err
		}},
		{"grant unheld to custom", func() error {
			_, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: admin, RoleID: ordinary.ID, ExpectedRevision: ordinary.Revision, PermissionKeys: []string{p.Key}})
			return err
		}},
		{"create unheld role", func() error {
			_, err := f.s.CreateRole(ctx, api.CreateOrgRoleInput{Actor: admin, Slug: "escalation", Name: "Escalation", PermissionKeys: []string{p.Key}})
			return err
		}},
		{"assign unheld role", func() error {
			_, rev, _ := f.repo.MemberRole(ctx, member.OrgID, member.UserID)
			_, err := f.s.SetMemberRole(ctx, api.SetOrgMemberRoleInput{Actor: admin, UserID: member.UserID, RoleID: secret.ID, ExpectedRoleRevision: secret.Revision, ExpectedAssignmentRevision: rev})
			return err
		}},
		{"assign owner", func() error {
			owner, _ := f.repo.RoleBySlug(ctx, f.owner.OrgID, "owner")
			_, rev, _ := f.repo.MemberRole(ctx, member.OrgID, member.UserID)
			_, err := f.s.SetMemberRole(ctx, api.SetOrgMemberRoleInput{Actor: admin, UserID: member.UserID, RoleID: owner.ID, ExpectedRoleRevision: owner.Revision, ExpectedAssignmentRevision: rev})
			return err
		}},

		{"fixed ownership promotion", func() error {
			return f.org.UpdateMemberRole(ctx, api.UpdateMemberRoleInput{OrgID: admin.OrgID, ActorID: admin.UserID, UserID: member.UserID, NewRole: domain.OrgRoleOwner})
		}},
		{"fixed owner demotion", func() error {
			return f.org.UpdateMemberRole(ctx, api.UpdateMemberRoleInput{OrgID: admin.OrgID, ActorID: admin.UserID, UserID: f.owner.UserID, NewRole: domain.OrgRoleMember})
		}},
		{"direct add owner", func() error {
			target := f.account(t)
			return f.org.AddMember(ctx, api.AddMemberInput{OrgID: admin.OrgID, ActorID: admin.UserID, UserID: target.UserID, Role: domain.OrgRoleOwner})
		}},
		{"assign own unheld role", func() error {
			_, rev, _ := f.repo.MemberRole(ctx, admin.OrgID, admin.UserID)
			_, err := f.s.SetMemberRole(ctx, api.SetOrgMemberRoleInput{Actor: admin, UserID: admin.UserID, RoleID: secret.ID, ExpectedRoleRevision: secret.Revision, ExpectedAssignmentRevision: rev})
			return err
		}},
		{"invite unheld role", func() error {
			_, err := f.invites.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: admin.OrgID, InvitedBy: admin.UserID, Email: "secret@example.test", OrgRoleID: secret.ID, ExpectedRoleRevision: secret.Revision})
			return err
		}},
		{"invite owner by ID", func() error {
			owner, _ := f.repo.RoleBySlug(ctx, f.owner.OrgID, "owner")
			_, err := f.invites.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: admin.OrgID, InvitedBy: admin.UserID, Email: "owner@example.test", OrgRoleID: owner.ID, ExpectedRoleRevision: owner.Revision})
			return err
		}},
		{"invite owner fixed", func() error {
			_, err := f.invites.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: admin.OrgID, InvitedBy: admin.UserID, Email: "fixed@example.test", Role: domain.OrgRoleOwner})
			return err
		}},
		{"delete organization", func() error {
			return f.org.DeleteOrg(ctx, api.DeleteOrgInput{OrgID: admin.OrgID, ActorID: admin.UserID})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); !errors.Is(err, domain.ErrOrgForbidden) {
				t.Fatalf("escalation allowed: %v", err)
			}
		})
	}
	// A previously valid invitation must not keep a revoked issuer ceiling.
	held := f.role(t, "issuer", "goauth.org.invites.create", "goauth.org.roles.assign", p.Key)
	issuer := f.member(t, domain.OrgRoleMember)
	f.assign(t, issuer, held)
	invitee := f.account(t)
	user, err := f.s.users.GetByID(ctx, invitee.UserID)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := f.invites.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: issuer.OrgID, InvitedBy: issuer.UserID, Email: user.Email, OrgRoleID: secret.ID, ExpectedRoleRevision: secret.Revision})
	if err != nil {
		t.Fatal(err)
	}
	// Acceptance needs the raw token; direct SQL fixture supplies a known hash.
	raw := uuid.NewString()
	if _, err := f.db.ExecContext(ctx, `UPDATE organization_invites SET code_hash=$1 WHERE id=$2`, hashToken(raw), invitation.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: held.ID, ExpectedRevision: held.Revision, PermissionKeys: []string{"goauth.org.invites.create", "goauth.org.roles.assign"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.invites.AcceptInvite(ctx, api.AcceptOrgInviteInput{UserID: invitee.UserID, RawCode: raw}); !errors.Is(err, domain.ErrOrgForbidden) {
		t.Fatalf("revoked issuer ceiling accepted invite: %v", err)
	}
}

func TestPermissionAppEscalationPaths(t *testing.T) {
	f := newAppFixture(t)
	ctx := t.Context()
	p := permission.App("app.projects.secret", "Secret", "")
	f.s.config.Catalog = extendTestCatalog(t, f.s.config.Catalog, p)
	if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), f.s.config.Catalog).SyncPermissions(ctx); err != nil {
		t.Fatal(err)
	}
	userRole, err := f.repo.RoleBySlug(ctx, "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: userRole.ID, ExpectedRevision: userRole.Revision, PermissionKeys: []string{p.Key}}); err != nil {
		t.Fatal(err)
	}
	operator := f.account(t)
	operatorRole := f.role(t, "operator", "goauth.app.roles.update", "goauth.app.roles.assign", "goauth.app.users.create", "goauth.app.invites.create", "goauth.app.invites.resend")
	f.assign(t, operator, operatorRole)
	target := f.account(t)
	ordinary := f.role(t, "empty")
	secret := f.role(t, "secret", p.Key)
	for _, test := range []struct {
		name string
		run  func() error
	}{
		{"edit own operator", func() error {
			_, err := f.s.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: operator, RoleID: operatorRole.ID, ExpectedRevision: operatorRole.Revision, PermissionKeys: append(slices.Clone(operatorRole.PermissionKeys), p.Key)})
			return err
		}},
		{"grant unheld to user", func() error {
			r, _ := f.repo.RoleBySlug(ctx, "user")
			_, err := f.s.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: operator, RoleID: r.ID, ExpectedRevision: r.Revision, PermissionKeys: []string{p.Key}})
			return err
		}},
		{"grant unheld to custom", func() error {
			_, err := f.s.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: operator, RoleID: ordinary.ID, ExpectedRevision: ordinary.Revision, PermissionKeys: []string{p.Key}})
			return err
		}},
		{"assign unheld role", func() error {
			u, _ := f.users.GetByID(ctx, target.UserID)
			_, err := f.s.SetUserRole(ctx, api.SetAppUserRoleInput{Actor: operator, UserID: target.UserID, RoleID: secret.ID, ExpectedRoleRevision: secret.Revision, ExpectedAssignmentRevision: u.AppRoleAssignmentRevision})
			return err
		}},
		{"assign platform admin", func() error {
			r, _ := f.repo.RoleBySlug(ctx, "admin")
			u, _ := f.users.GetByID(ctx, target.UserID)
			_, err := f.s.SetUserRole(ctx, api.SetAppUserRoleInput{Actor: operator, UserID: target.UserID, RoleID: r.ID, ExpectedRoleRevision: r.Revision, ExpectedAssignmentRevision: u.AppRoleAssignmentRevision})
			return err
		}},
		{"create with elevated default", func() error {
			return f.users.WithAdminGuard(ctx, func(ctx context.Context) error { return f.s.AssignCreatedRole(ctx, operator, &domain.User{}, "", 0) })
		}},
		{"create with explicit platform admin", func() error {
			r, _ := f.repo.RoleBySlug(ctx, "admin")
			return f.users.WithAdminGuard(ctx, func(ctx context.Context) error {
				return f.s.AssignCreatedRole(ctx, operator, &domain.User{}, r.ID, r.Revision)
			})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); !errors.Is(err, domain.ErrForbidden) {
				t.Fatalf("escalation allowed: %v", err)
			}
		})
	}
	adminCfg := defaultTestConfig()
	adminCfg.AppPermissions = f.s
	adminService := NewAdminService(f.db, f.users, nil, nil, nil, &testutil.MockHasher{}, adminCfg, f.s.sessionSvc)
	if _, err := adminService.CreateUser(ctx, api.CreateUserInput{ActorID: operator.UserID, Email: "created-escalation@example.test", Password: "Passw0rd!", Name: "Escalation"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("public account creation bypassed baseline ceiling: %v", err)
	}
	if user, err := f.users.GetByEmail(ctx, "created-escalation@example.test"); err != nil || user != nil {
		t.Fatalf("rejected creation persisted: %+v %v", user, err)
	}
	cfg := defaultTestConfig()
	cfg.AppPermissions = f.s
	cfg.InviteSignup = true
	invites := sqlstore.NewInviteRepository(f.db)
	svc := NewInviteService(f.users, sqlstore.NewSessionRepository(f.db), invites, &testutil.MockHasher{}, token.New(), &testutil.MockMailer{}, f.db, cfg, f.s.sessionSvc, nil)
	if _, err := svc.CreateInvite(ctx, api.CreateInviteInput{AdminID: operator.UserID, Email: "unheld@example.test"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("unheld baseline invitation allowed: %v", err)
	}
	// Durable invitations must also recheck a changed baseline at redemption.
	raw := uuid.NewString()
	now := time.Now().UTC()
	id := uuid.NewString()
	if err := invites.Create(ctx, &domain.Invite{ID: id, Email: "pending@example.test", Code: hashToken(raw), Status: domain.InvitePending, CreatedBy: operator.UserID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := svc.ResendInviteEmail(ctx, api.ResendInviteEmailInput{ActorID: f.admin.UserID, InviteID: id}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("resend bypassed issuer ceiling: %v", err)
	}
	if _, err := svc.CompleteInviteRegistration(ctx, api.CompleteInviteRegistrationInput{Code: raw, Name: "Pending", Password: "Passw0rd!", ConfirmPassword: "Passw0rd!"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("redemption bypassed issuer ceiling: %v", err)
	}
	pending, err := invites.GetByID(ctx, id)
	if err != nil || pending.Status != domain.InvitePending {
		t.Fatalf("rejected invite consumed: %+v %v", pending, err)
	}
	if u, err := f.users.GetByEmail(ctx, "pending@example.test"); err != nil || u != nil {
		t.Fatalf("rejected invitation created user: %+v %v", u, err)
	}
}

func TestPermissionLegacyBaselineGrantsRemainInert(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		f := newAppFixture(t)
		actor := f.account(t)
		role, err := f.repo.RoleBySlug(t.Context(), "user")
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope != permission.ScopeApp {
				continue
			}
			row, err := f.repo.PermissionByKey(t.Context(), p.Key)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, row.ID)
		}
		if err := f.users.WithAdminGuard(t.Context(), func(ctx context.Context) error {
			return f.repo.ReplaceRoleGrants(ctx, role.ID, ids, f.admin.UserID, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope == permission.ScopeApp {
				f.allowed(t, actor, p.Key, false)
			}
		}
		access, err := f.s.ListEffectivePermissions(t.Context(), api.ListAppEffectivePermissionsInput{Actor: actor})
		if err != nil || len(access.PermissionKeys) != 0 {
			t.Fatalf("legacy user grants leaked: %+v %v", access, err)
		}
		if err := f.users.WithAdminGuard(t.Context(), func(ctx context.Context) error { return f.s.requireInvitationBaseline(ctx, actor.UserID) }); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("legacy invite grant retained authority: %v", err)
		}
	})
	t.Run("member", func(t *testing.T) {
		f := newOrgPermissionFixture(t)
		actor := f.member(t, domain.OrgRoleMember)
		role, err := f.repo.RoleBySlug(t.Context(), actor.OrgID, "member")
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope != permission.ScopeOrg {
				continue
			}
			row, err := f.repo.PermissionByKey(t.Context(), actor.OrgID, p.Key)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, row.ID)
		}
		if err := f.s.users.WithAdminGuard(t.Context(), func(ctx context.Context) error {
			return f.repo.ReplaceRoleGrants(ctx, actor.OrgID, role.ID, ids, f.owner.UserID, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		for _, p := range permissioncatalog.Builtins() {
			if p.Scope == permission.ScopeOrg {
				f.allowed(t, actor, p.Key, p.Key == "goauth.org.organization.read" || p.Key == "goauth.org.members.read")
			}
		}
		access, err := f.s.ListEffectivePermissions(t.Context(), api.ListOrgEffectivePermissionsInput{Actor: actor})
		if err != nil || !slices.Equal(access.PermissionKeys, []string{"goauth.org.members.read", "goauth.org.organization.read"}) {
			t.Fatalf("legacy member grants leaked: %+v %v", access, err)
		}
	})
}

func TestPermissionRetainedUndeclaredKeysCannotBypassBaselinePolicy(t *testing.T) {
	t.Run("app user", func(t *testing.T) {
		f := newAppFixture(t)
		ctx := t.Context()
		p := permission.App("goauth.future.read", "Future library action", "")
		c := extendTestCatalog(t, f.s.config.Catalog, p)
		f.s.config.Catalog = c
		if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), c).SyncPermissions(ctx); err != nil {
			t.Fatal(err)
		}
		definition, err := f.repo.PermissionByKey(ctx, p.Key)
		if err != nil {
			t.Fatal(err)
		}
		role, err := f.repo.RoleBySlug(ctx, "user")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			return f.repo.ReplaceRoleGrants(ctx, role.ID, []string{definition.ID}, f.admin.UserID, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		actor := f.account(t)
		f.s.config.Catalog = permissioncatalog.Default()
		if _, err := f.s.SetRolePermissions(ctx, api.SetAppRolePermissionsInput{Actor: f.admin, RoleID: role.ID, ExpectedRevision: role.Revision, PermissionKeys: []string{p.Key}}); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("retained undeclared key bypassed baseline boundary: %v", err)
		}
		f.allowed(t, actor, p.Key, false)
		f.s.config.Catalog = c
		if err := NewPermissionSyncService(f.users, sqlstore.NewPermissionCatalogRepository(f.db), c).SyncPermissions(ctx); err != nil {
			t.Fatal(err)
		}
		f.allowed(t, actor, p.Key, false)
	})
	t.Run("org member", func(t *testing.T) {
		f := newOrgPermissionFixture(t)
		ctx := t.Context()
		p := permission.Org("goauth.future.read", "Future library action", "")
		c := extendTestCatalog(t, f.s.config.Catalog, p)
		f.s.config.Catalog = c
		if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), c).SyncPermissions(ctx); err != nil {
			t.Fatal(err)
		}
		definition, err := f.repo.PermissionByKey(ctx, f.owner.OrgID, p.Key)
		if err != nil {
			t.Fatal(err)
		}
		role, err := f.repo.RoleBySlug(ctx, f.owner.OrgID, "member")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			return f.repo.ReplaceRoleGrants(ctx, f.owner.OrgID, role.ID, []string{definition.ID}, f.owner.UserID, time.Now().UTC())
		}); err != nil {
			t.Fatal(err)
		}
		actor := f.member(t, domain.OrgRoleMember)
		f.s.config.Catalog = permissioncatalog.Default()
		if _, err := f.s.SetRolePermissions(ctx, api.SetOrgRolePermissionsInput{Actor: f.owner, RoleID: role.ID, ExpectedRevision: role.Revision, PermissionKeys: []string{p.Key}}); !errors.Is(err, domain.ErrOrgForbidden) {
			t.Fatalf("retained undeclared key bypassed baseline boundary: %v", err)
		}
		f.allowed(t, actor, p.Key, false)
		f.s.config.Catalog = c
		if err := NewPermissionSyncService(f.s.users, sqlstore.NewPermissionCatalogRepository(f.db), c).SyncPermissions(ctx); err != nil {
			t.Fatal(err)
		}
		f.allowed(t, actor, p.Key, false)
	})
}
