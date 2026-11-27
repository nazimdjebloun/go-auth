package api

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
)

// Fellow members see a membership and the member's name and email, never the
// account's platform role, ban, verification, 2FA, or login data.
func TestOrgMemberViewExposesOnlyTheMemberProfile(t *testing.T) {
	now := time.Now().UTC()
	roleID := "app-role"
	detail := domain.OrgMemberDetail{
		OrgMember: domain.OrgMember{OrgID: "org", UserID: "user", Role: domain.OrgRoleOwner, JoinedAt: now},
		User: &domain.User{
			ID: "user", Email: "owner@example.com", Name: "Owner",
			Role: domain.RoleAdmin, AppRoleID: &roleID, AppRoleAssignmentRevision: 3,
			IsVerified: true, VerifiedAt: &now, IsBanned: true, BannedAt: &now,
			TwoFactorEnabled: true, LastLoginAt: &now, OrgOwnerCount: 4, CreatedAt: now, UpdatedAt: now,
		},
	}
	data, err := json.Marshal(NewOrgMemberView(detail))
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		User map[string]any `json:"user"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(body.User))
	for key := range body.User {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if want := []string{"email", "id", "name"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("member user keys = %v, want %v: %s", keys, want, data)
	}
	if body.User["email"] != "owner@example.com" || body.User["name"] != "Owner" || body.User["id"] != "user" {
		t.Fatalf("member profile values lost: %s", data)
	}
	var member domain.OrgMember
	if err := json.Unmarshal(data, &member); err != nil {
		t.Fatal(err)
	}
	if member.UserID != "user" || member.Role != domain.OrgRoleOwner || !member.JoinedAt.Equal(now) {
		t.Fatalf("membership fields lost: %s", data)
	}

	if view := NewOrgMemberView(domain.OrgMemberDetail{OrgMember: detail.OrgMember}); view.User != nil {
		t.Fatalf("a detail without a user produced a profile: %+v", view.User)
	}
}
