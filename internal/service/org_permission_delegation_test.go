package service

import (
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// Deleting or updating a business definition requires the non-owner to hold
// the target key — never just the operation's management permission.

// An eligible caller can inspect both endpoints for a banned member or a
// member assigned a disabled custom role: role read and access read both
// stay available while permissionKeys stay empty.
func TestOrgPermissionsAccessInspectDisabledRoleTarget(t *testing.T) {
	f := newOrgPermissionFixture(t)
	member := f.member(t, domain.OrgRoleMember)
	role := f.role(t, "limited")
	f.assign(t, member, role)
	disabled := false
	if _, err := f.s.UpdateRole(t.Context(), api.UpdateOrgRoleInput{Actor: f.owner, RoleID: role.ID, ExpectedRevision: role.Revision, IsEnabled: &disabled}); err != nil {
		t.Fatal(err)
	}

	roleResult, err := f.s.GetMemberRole(t.Context(), api.GetOrgMemberRoleInput{Actor: f.owner, UserID: member.UserID})
	if err != nil {
		t.Fatalf("disabled role not inspectable: %v", err)
	}
	if roleResult.Role.IsEnabled {
		t.Fatalf("expected disabled role: %+v", roleResult.Role)
	}
	access, err := f.s.ListEffectivePermissions(t.Context(), api.ListOrgEffectivePermissionsInput{Actor: f.owner, UserID: member.UserID})
	if err != nil {
		t.Fatalf("disabled target not inspectable on access: %v", err)
	}
	if access.Role.IsEnabled || access.IsFullAccess || len(access.PermissionKeys) != 0 || access.AssignmentRevision != 1 {
		t.Fatalf("ineligible target exposed access: %+v", access)
	}
}
