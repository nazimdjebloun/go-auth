package sqlstore

import (
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// ListMembers loads each member's full account, so the admin member list
// reports the same user a lookup by ID does instead of zero values for the
// columns a partial select left out.
func TestListMembersLoadsTheFullUser(t *testing.T) {
	db := backendDB(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	users := NewUserRepository(db)
	orgs := NewOrgRepository(db)

	id := uuid.NewString()
	if err := users.Create(ctx, &domain.User{ID: id, Email: id + "@example.com", Name: "Member", Role: domain.RoleUser, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET is_verified=$1, verified_at=$2, two_factor_enabled=$3, org_owner_count=$4, last_login_at=$5 WHERE id=$6`,
		true, now, true, 2, now, id); err != nil {
		t.Fatal(err)
	}
	orgID := uuid.NewString()
	if err := orgs.Create(ctx, &domain.Organization{ID: orgID, Name: "Org", Slug: "org-" + orgID[:8], CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMember(ctx, &domain.OrgMember{OrgID: orgID, UserID: id, Role: domain.OrgRoleOwner, JoinedAt: now}); err != nil {
		t.Fatal(err)
	}

	want, err := users.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !want.TwoFactorEnabled || want.OrgOwnerCount != 2 || want.LastLoginAt == nil || want.VerifiedAt == nil {
		t.Fatalf("fixture did not set the account fields: %+v", want)
	}
	members, err := orgs.ListMembers(ctx, orgID, storage.OrgMemberFilter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || members[0].UserID != id || members[0].Role != domain.OrgRoleOwner {
		t.Fatalf("members = %+v", members)
	}
	if !reflect.DeepEqual(members[0].User, want) {
		t.Fatalf("member user differs from GetByID:\n got  %+v\n want %+v", members[0].User, want)
	}
}
