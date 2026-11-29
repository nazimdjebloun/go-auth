package integration_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/testdb"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/port"
)

func openOrgAuth(t *testing.T, db *sql.DB, mailer port.Mailer) *goauth.Auth {
	t.Helper()
	migrateDB(t, db, testdb.Driver(db))
	cfg, err := goauth.NewConfig(
		goauth.WithPasswordHashing(goauth.PasswordHashingConfig{BcryptCost: 4}),
		goauth.WithApp(goauth.AppConfig{
			Name:    "TestApp",
			BaseURL: "http://localhost:8080",
			Database: goauth.DatabaseConfig{
				DB:     db,
				Driver: testAuthDriver(db),
			}, Environment: goauth.EnvironmentDev,
		}),
		goauth.WithSession(goauth.SessionConfig{
			TTL:             1 * time.Hour,
			IdleTTL:         1 * time.Hour,
			RefreshTokenTTL: 1 * time.Hour,
			TokenTTL:        1 * time.Hour,
		}),

		goauth.WithBrowser(goauth.BrowserConfig{AllowedOrigins: []string{"http://localhost:8080"}, Cookies: goauth.CookieConfig{Name: "goauth_session"}}), goauth.WithSecurity(goauth.SecurityConfig{
			AllowHTTPURLs: goauth.AllowPlaintextEmailLinks(),
		}),
		goauth.WithRegistration(goauth.RegistrationConfig{
			EmailPassword:       true,
			OAuth:               false,
			InviteSignup:        false,
			AllowPublic:         true,
			InviteTTL:           1 * time.Hour,
			VerificationCodeTTL: 1 * time.Hour,
		}),

		goauth.WithMailer(mailer),
		goauth.WithSecret(goauth.Secret{Current: "0123456789abcdef0123456789abcdef"}),
		goauth.WithOrganizations(goauth.OrganizationConfig{
			Enabled: true,
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	a, err := goauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestOrg_CreateOrgAndGetByID(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "My Org", Slug: "my-org", OwnerID: res.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateOrg failed: %v", err)
	}
	if org.Name != "My Org" || org.Slug != "my-org" {
		t.Errorf("Name=%q Slug=%q", org.Name, org.Slug)
	}
	if org.OwnerCount != 1 || org.MemberCount != 1 {
		t.Errorf("OwnerCount=%d MemberCount=%d", org.OwnerCount, org.MemberCount)
	}

	var dbName, dbSlug string
	var dbOwnerCount, dbMemberCount int
	if err := db.QueryRow(testdb.SQL(db, "SELECT name,slug,owner_count,member_count FROM organizations WHERE id=?"), org.ID).
		Scan(&dbName, &dbSlug, &dbOwnerCount, &dbMemberCount); err != nil {
		t.Fatalf("query org: %v", err)
	}
	if dbOwnerCount != 1 || dbMemberCount != 1 {
		t.Errorf("db counts: owner=%d member=%d", dbOwnerCount, dbMemberCount)
	}

	var role string
	if err := db.QueryRow(testdb.SQL(db, "SELECT role FROM organization_members WHERE org_id=? AND user_id=?"), org.ID, res.User.ID).
		Scan(&role); err != nil {
		t.Fatalf("query membership: %v", err)
	}
	if role != "owner" {
		t.Errorf("role=%q", role)
	}

	got, err := a.Services().Org.GetByID(ctx, api.GetOrgInput{OrgID: org.ID, ActorID: res.User.ID})
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if got.ID != org.ID {
		t.Error("GetByID wrong org")
	}
}

func TestOrg_CreateOrgDuplicateSlug(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "u@test.com", Password: validTestPassword(), Name: "U",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	if _, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "First", Slug: "dup", OwnerID: res.User.ID,
	}); err != nil {
		t.Fatal(err)
	}

	_, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Second", Slug: "dup", OwnerID: res.User.ID,
	})
	if err == nil {
		t.Fatal("expected error for duplicate slug")
	}
	if err.Error() != domain.ErrOrgSlugExists.Error() {
		t.Errorf("expected slug exists error, got %v", err)
	}
}

func TestOrg_CreateOrgReservedSlug(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "u@test.com", Password: validTestPassword(), Name: "U",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	_, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Admin", Slug: "admin", OwnerID: res.User.ID,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if err.Error() != domain.ErrOrgSlugReserved.Error() {
		t.Errorf("got %v", err)
	}
}

func TestOrg_GetBySlug(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "u@test.com", Password: validTestPassword(), Name: "U",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "By Slug", Slug: "by-slug", OwnerID: res.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := a.Services().Org.GetBySlug(ctx, api.GetOrgBySlugInput{Slug: "by-slug", ActorID: res.User.ID})
	if err != nil {
		t.Fatalf("GetBySlug failed: %v", err)
	}
	if got.ID != org.ID {
		t.Error("GetBySlug wrong org")
	}

	_, err = a.Services().Org.GetBySlug(ctx, api.GetOrgBySlugInput{Slug: "nonexistent", ActorID: res.User.ID})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestOrg_UpdateOrg(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "u@test.com", Password: validTestPassword(), Name: "U",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Old Name", Slug: "old-slug", OwnerID: res.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	newName, newSlug := "New Name", "new-slug"
	updated, err := a.Services().Org.UpdateOrg(ctx, api.UpdateOrgInput{
		OrgID: org.ID, Name: &newName, Slug: &newSlug, ActorID: res.User.ID,
	})
	if err != nil {
		t.Fatalf("UpdateOrg failed: %v", err)
	}
	if updated.Name != newName || updated.Slug != newSlug {
		t.Errorf("Name=%q Slug=%q", updated.Name, updated.Slug)
	}

	var dbSlug string
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT slug FROM organizations WHERE id=?"), org.ID).Scan(&dbSlug))
	if dbSlug != newSlug {
		t.Errorf("db slug=%q", dbSlug)
	}
}

func TestOrg_DeleteOrg(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()
	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "u@test.com", Password: validTestPassword(), Name: "U",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "To Delete", Slug: "to-delete", OwnerID: res.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Org.DeleteOrg(ctx, api.DeleteOrgInput{OrgID: org.ID, ActorID: res.User.ID}); err != nil {
		t.Fatalf("DeleteOrg failed: %v", err)
	}

	if _, err := a.Services().Org.GetByID(ctx, api.GetOrgInput{OrgID: org.ID, ActorID: res.User.ID}); err == nil {
		t.Fatal("expected error after deletion")
	}
}

func TestOrg_AddAndRemoveMember(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	member, aerr := a.Register(ctx, api.RegisterInput{
		Email: "member@test.com", Password: validTestPassword(), Name: "Member",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Team", Slug: "team", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
		OrgID: org.ID, UserID: member.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
	}); err != nil {
		t.Fatalf("AddMember failed: %v", err)
	}

	m, err := a.Trusted().Org.GetMembership(ctx, api.GetOrgMembershipInput{OrgID: org.ID, UserID: member.User.ID})
	if err != nil {
		t.Fatalf("GetMembership failed: %v", err)
	}
	if m.Role != domain.OrgRoleMember {
		t.Errorf("role=%q", m.Role)
	}

	var dbCount int
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT member_count FROM organizations WHERE id=?"), org.ID).Scan(&dbCount))
	if dbCount != 2 {
		t.Errorf("member_count=%d", dbCount)
	}

	if err := a.Services().Org.RemoveMember(ctx, api.RemoveMemberInput{OrgID: org.ID, UserID: member.User.ID, ActorID: owner.User.ID}); err != nil {
		t.Fatalf("RemoveMember failed: %v", err)
	}

	if _, err := a.Trusted().Org.GetMembership(ctx, api.GetOrgMembershipInput{OrgID: org.ID, UserID: member.User.ID}); err == nil {
		t.Fatal("expected error after removal")
	}
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT member_count FROM organizations WHERE id=?"), org.ID).Scan(&dbCount))
	if dbCount != 1 {
		t.Errorf("member_count=%d", dbCount)
	}
}

func TestOrg_AddDuplicateMember(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Dup", Slug: "dup", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = a.Services().Org.AddMember(ctx, api.AddMemberInput{
		OrgID: org.ID, UserID: owner.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if err.Error() != domain.ErrOrgMemberExists.Error() {
		t.Errorf("got %v", err)
	}
}

func TestOrg_UpdateMemberRole(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	member, aerr := a.Register(ctx, api.RegisterInput{
		Email: "member@test.com", Password: validTestPassword(), Name: "Member",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Roles", Slug: "roles", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
		OrgID: org.ID, UserID: member.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
	}); err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Org.UpdateMemberRole(ctx, api.UpdateMemberRoleInput{
		OrgID: org.ID, UserID: member.User.ID, NewRole: domain.OrgRoleOwner, ActorID: owner.User.ID,
	}); err != nil {
		t.Fatalf("promote failed: %v", err)
	}

	var dbRole string
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT role FROM organization_members WHERE org_id=? AND user_id=?"), org.ID, member.User.ID).Scan(&dbRole))
	if dbRole != "owner" {
		t.Errorf("role=%q", dbRole)
	}

	var dbOwnerCount int
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT owner_count FROM organizations WHERE id=?"), org.ID).Scan(&dbOwnerCount))
	if dbOwnerCount != 2 {
		t.Errorf("owner_count=%d", dbOwnerCount)
	}
}

func TestOrg_CannotRemoveLastOwner(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "OnlyOne", Slug: "only-one", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Org.RemoveMember(ctx, api.RemoveMemberInput{OrgID: org.ID, UserID: owner.User.ID, ActorID: owner.User.ID}); err == nil {
		t.Fatal("expected error")
	}
}

func TestOrg_ListMembers(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "List", Slug: "list", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, email := range []string{"m1@test.com", "m2@test.com", "m3@test.com"} {
		u, rerr := a.Register(ctx, api.RegisterInput{
			Email: email, Password: validTestPassword(), Name: "M",
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
			OrgID: org.ID, UserID: u.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	two := 2
	result, err := a.Services().Org.ListMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID, Offset: 0, Limit: &two})
	if err != nil {
		t.Fatalf("ListMembers failed: %v", err)
	}
	if len(result.Members) > 2 {
		t.Errorf("expected <=2, got %d", len(result.Members))
	}
	count, err := a.Services().Org.CountMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatalf("CountMembers failed: %v", err)
	}
	if count < 4 {
		t.Errorf("total=%d, want >=4", count)
	}

	// Exact-order assertion: default sort is joined_at ascending, and the
	// owner is added first (during CreateOrg), so with Limit:2 the first
	// page must start with the owner.
	ordered, err := a.Services().Org.ListMembers(ctx, api.ListMembersInput{
		OrgID: org.ID, ActorID: owner.User.ID, OrderBy: "joined_at", OrderDirection: "asc",
	})
	if err != nil {
		t.Fatalf("ListMembers (ordered) failed: %v", err)
	}
	if len(ordered.Members) == 0 || ordered.Members[0].UserID != owner.User.ID {
		t.Fatalf("expected owner (%s) first in joined_at asc order, got %+v", owner.User.ID, ordered.Members)
	}
}

func TestOrg_ListMembers_LimitSemantics(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "LimitTest", Slug: "limit-test", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 24; i++ { // + the owner = 25 members total
		u, rerr := a.Register(ctx, api.RegisterInput{
			Email: fmt.Sprintf("m%d@test.com", i), Password: validTestPassword(), Name: "M",
		})
		if rerr != nil {
			t.Fatal(rerr)
		}
		if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
			OrgID: org.ID, UserID: u.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Limit left nil (not set) — must default to 20, proving the repo's
	// real SQL LIMIT clause actually gets applied, not just the mock.
	defaultResult, err := a.Services().Org.ListMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatalf("ListMembers (default) failed: %v", err)
	}
	if len(defaultResult.Members) != 20 || defaultResult.Limit != 20 {
		t.Errorf("expected 20 members (default limit), got %d, limit=%d", len(defaultResult.Members), defaultResult.Limit)
	}
	count2, err := a.Services().Org.CountMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatalf("CountMembers failed: %v", err)
	}
	if count2 != 25 {
		t.Errorf("expected total 25, got %d", count2)
	}

	// Explicit Limit: 0 — must return everything, proving the repo's real
	// SQL genuinely omits LIMIT/OFFSET rather than defaulting.
	zero := 0
	unlimited, err := a.Services().Org.ListMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID, Limit: &zero})
	if err != nil {
		t.Fatalf("ListMembers (unlimited) failed: %v", err)
	}
	if len(unlimited.Members) != 25 || unlimited.Limit != 0 {
		t.Errorf("expected all 25 members (unlimited), got %d, limit=%d", len(unlimited.Members), unlimited.Limit)
	}
}

func TestOrg_ListMembers_Search(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "SearchOrg", Slug: "search-org", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	alice, rerr := a.Register(ctx, api.RegisterInput{
		Email: "alice@test.com", Password: validTestPassword(), Name: "Alice Anderson",
	})
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
		OrgID: org.ID, UserID: alice.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
	}); err != nil {
		t.Fatal(err)
	}

	bob, rerr := a.Register(ctx, api.RegisterInput{
		Email: "bob@test.com", Password: validTestPassword(), Name: "Bob Baker",
	})
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := a.Services().Org.AddMember(ctx, api.AddMemberInput{
		OrgID: org.ID, UserID: bob.User.ID, Role: domain.OrgRoleMember, ActorID: owner.User.ID,
	}); err != nil {
		t.Fatal(err)
	}

	search := "alice"
	result, err := a.Services().Org.ListMembers(ctx, api.ListMembersInput{OrgID: org.ID, ActorID: owner.User.ID, Search: &search})
	if err != nil {
		t.Fatalf("ListMembers failed: %v", err)
	}
	if len(result.Members) != 1 || result.Members[0].UserID != alice.User.ID {
		t.Fatalf("expected only Alice, got %+v", result.Members)
	}
}

func TestOrg_ListUserOrgs(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org1, _ := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "A", Slug: "org-a", OwnerID: owner.User.ID,
	})
	org2, _ := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "B", Slug: "org-b", OwnerID: owner.User.ID,
	})

	result, err := a.Trusted().Org.ListUserOrgs(ctx, api.ListUserOrgsInput{UserID: owner.User.ID})
	if err != nil {
		t.Fatalf("ListUserOrgs failed: %v", err)
	}
	if len(result.Orgs) != 2 {
		t.Errorf("expected 2, got %d", len(result.Orgs))
	}

	ids := map[string]bool{org1.ID: true, org2.ID: true}
	for _, o := range result.Orgs {
		delete(ids, o.ID)
	}
	if len(ids) != 0 {
		t.Error("returned orgs don't match")
	}

	// Exact-order assertion: sort by name descending, "B" before "A".
	descResult, err := a.Trusted().Org.ListUserOrgs(ctx, api.ListUserOrgsInput{
		UserID: owner.User.ID, OrderBy: "name", OrderDirection: "desc",
	})
	if err != nil {
		t.Fatalf("ListUserOrgs (desc) failed: %v", err)
	}
	if len(descResult.Orgs) != 2 || descResult.Orgs[0].Name != "B" || descResult.Orgs[1].Name != "A" {
		t.Fatalf("expected [B, A] descending, got %+v", descResult.Orgs)
	}
}

func TestOrg_ListUserOrgs_Search(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	acme, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Acme Corp", Slug: "acme-corp", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Widgets Inc", Slug: "widgets-inc", OwnerID: owner.User.ID,
	}); err != nil {
		t.Fatal(err)
	}

	search := "acme"
	result, err := a.Trusted().Org.ListUserOrgs(ctx, api.ListUserOrgsInput{UserID: owner.User.ID, Search: &search})
	if err != nil {
		t.Fatalf("ListUserOrgs failed: %v", err)
	}
	if len(result.Orgs) != 1 || result.Orgs[0].ID != acme.ID {
		t.Fatalf("expected only Acme Corp, got %+v", result.Orgs)
	}
}

func TestOrg_CreateOrgInviteAndDelete(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "InviteTest", Slug: "invite-test", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	invite, err := a.Services().OrgInvite.CreateOrgInvite(ctx, api.CreateOrgInviteInput{
		OrgID: org.ID, Email: "newguy@test.com", Role: domain.OrgRoleMember, InvitedBy: owner.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateOrgInvite failed: %v", err)
	}
	if invite.OrgID != org.ID {
		t.Error("mismatch")
	}

	var dbEmail, dbRole string
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT email, role FROM organization_invites WHERE id=?"), invite.ID).Scan(&dbEmail, &dbRole))
	if dbEmail != "newguy@test.com" || dbRole != "member" {
		t.Errorf("email=%q role=%q", dbEmail, dbRole)
	}

	result, err := a.Services().OrgInvite.ListOrgInvites(ctx, api.ListOrgInvitesInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatalf("ListOrgInvites failed: %v", err)
	}
	if len(result.Invites) != 1 {
		t.Errorf("expected 1, got %d", len(result.Invites))
	}

	if err := a.Services().OrgInvite.DeleteOrgInvite(ctx, api.DeleteOrgInviteInput{
		OrgID:    org.ID,
		InviteID: invite.ID,
		ActorID:  owner.User.ID,
	}); err != nil {
		t.Fatalf("DeleteOrgInvite failed: %v", err)
	}

	afterDelete, err := a.Services().OrgInvite.ListOrgInvites(ctx, api.ListOrgInvitesInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(afterDelete.Invites) != 0 {
		t.Errorf("expected 0 invites after delete, got %d", len(afterDelete.Invites))
	}
	count, err := a.Services().OrgInvite.CountOrgInvites(ctx, api.ListOrgInvitesInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Errorf("expected count 0 after delete, got %d", count)
	}
}

func TestOrg_MaxOrgLimit(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	for i := 0; i < 3; i++ {
		slug := "limit-" + string(rune('a'+i))
		if _, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
			Name: slug, Slug: slug, OwnerID: owner.User.ID,
		}); err != nil {
			t.Fatalf("create %d failed: %v", i, err)
		}
	}

	result, err := a.Trusted().Org.ListUserOrgs(ctx, api.ListUserOrgsInput{UserID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Orgs) != 3 {
		t.Errorf("expected 3, got %d", len(result.Orgs))
	}
}

func TestOrg_AcceptInvite_AndBecomesMember(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	invitee, aerr := a.Register(ctx, api.RegisterInput{
		Email: "invitee@test.com", Password: validTestPassword(), Name: "Invitee",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "AcceptTest", Slug: "accept-test", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	invite, err := a.Services().OrgInvite.CreateOrgInvite(ctx, api.CreateOrgInviteInput{
		OrgID: org.ID, Email: "invitee@test.com", Role: domain.OrgRoleMember, InvitedBy: owner.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateOrgInvite failed: %v", err)
	}
	if invite.RawCode == "" {
		t.Fatal("expected non-empty RawCode on creation")
	}

	// Accept the invite
	if err := a.Trusted().OrgInvite.AcceptInvite(ctx, api.AcceptOrgInviteInput{
		UserID: invitee.User.ID, RawCode: invite.RawCode,
	}); err != nil {
		t.Fatalf("AcceptInvite failed: %v", err)
	}

	// Verify membership
	m, err := a.Trusted().Org.GetMembership(ctx, api.GetOrgMembershipInput{OrgID: org.ID, UserID: invitee.User.ID})
	if err != nil {
		t.Fatalf("GetMembership after accept failed: %v", err)
	}
	if m.Role != domain.OrgRoleMember {
		t.Errorf("role=%q, want member", m.Role)
	}

	// Member count incremented
	var dbCount int
	checkTestErrors(t).noError(db.QueryRow(testdb.SQL(db, "SELECT member_count FROM organizations WHERE id=?"), org.ID).Scan(&dbCount))
	if dbCount != 2 {
		t.Errorf("member_count=%d, want 2", dbCount)
	}

	// Invite is claimed (no longer listed)
	result, err := a.Services().OrgInvite.ListOrgInvites(ctx, api.ListOrgInvitesInput{OrgID: org.ID, ActorID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Invites) != 0 {
		t.Errorf("expected 0 pending invites, got %d", len(result.Invites))
	}
}

func TestOrg_AcceptInvite_WrongEmail(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	owner, aerr := a.Register(ctx, api.RegisterInput{
		Email: "owner@test.com", Password: validTestPassword(), Name: "Owner",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	invitee, aerr := a.Register(ctx, api.RegisterInput{
		Email: "wrong@test.com", Password: validTestPassword(), Name: "Wrong",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "EmailMismatch", Slug: "email-mismatch", OwnerID: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	invite, err := a.Services().OrgInvite.CreateOrgInvite(ctx, api.CreateOrgInviteInput{
		OrgID: org.ID, Email: "expected@test.com", Role: domain.OrgRoleMember, InvitedBy: owner.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = a.Trusted().OrgInvite.AcceptInvite(ctx, api.AcceptOrgInviteInput{
		UserID: invitee.User.ID, RawCode: invite.RawCode,
	})
	if err == nil {
		t.Fatal("expected error for wrong email")
	}
	if err.Error() != domain.ErrOrgInviteEmailMismatch.Error() {
		t.Errorf("expected email mismatch error, got %v", err)
	}
}

// TestActiveOrg_RoundTripThroughHTTP exercises PUT/DELETE /auth/orgs/active
// through the mounted handlers against the real SQL store. Regression test for
// a pre-existing bug where OrgService.ClearActiveOrg passed the session ID
// into the repo's user-ID parameter, so the clearing UPDATE could never match
// a row and DELETE /auth/orgs/active was a silent no-op that still returned
// 200.
func TestActiveOrg_RoundTripThroughHTTP(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAuth(t, db, &testMailer{})
	defer closeAuth(t, a)

	ctx := context.Background()

	res, aerr := a.Register(ctx, api.RegisterInput{
		Email: "active@test.com", Password: validTestPassword(), Name: "Active",
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{
		Name: "Active Org", Slug: "active-org", OwnerID: res.User.ID,
	})
	if err != nil {
		t.Fatalf("CreateOrg failed: %v", err)
	}

	login, aerr := a.Services().Auth.Login(ctx, api.LoginInput{
		Email: "active@test.com", Password: validTestPassword(),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}

	mux := http.NewServeMux()
	if err := a.Mount(mux); err != nil {
		t.Fatal(err)
	}

	sessionCookie := secureRequestCookie("goauth_session", login.SessionToken)

	// GET /auth/csrf-token establishes the CSRF double-submit cookie that the
	// state-changing routes below require. (The PUT/DELETE themselves prove
	// the session cookie authenticates: they'd 401 otherwise.)
	meReq := httptest.NewRequest("GET", "/auth/csrf-token", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/csrf-token: expected 200, got %d", meRec.Code)
	}
	var csrf string
	for _, c := range meRec.Result().Cookies() {
		if c.Name == "_csrf" {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatal("expected a _csrf cookie from GET /auth/csrf-token")
	}

	csrfCookie := secureRequestCookie("_csrf", csrf)
	origin := "http://localhost:8080"

	// PUT /auth/orgs/active — set the active org.
	putReq := httptest.NewRequest(http.MethodPut, "/auth/orgs/active", strings.NewReader(`{"orgId":"`+org.ID+`"}`))
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("Origin", origin)
	putReq.Header.Set("X-CSRF-Token", csrf)
	putReq.AddCookie(sessionCookie)
	putReq.AddCookie(csrfCookie)
	putRec := httptest.NewRecorder()
	mux.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /auth/orgs/active: expected 200, got %d (body %q)", putRec.Code, putRec.Body.String())
	}

	var activeOrgID, activeRole sql.NullString
	if err := db.QueryRow(testdb.SQL(db, "SELECT active_org_id, active_org_role FROM sessions WHERE id=?"), login.Session.ID).
		Scan(&activeOrgID, &activeRole); err != nil {
		t.Fatalf("query session after set: %v", err)
	}
	if !activeOrgID.Valid || activeOrgID.String != org.ID {
		t.Errorf("expected active_org_id %q after PUT, got %q", org.ID, activeOrgID.String)
	}
	if !activeRole.Valid || activeRole.String != "owner" {
		t.Errorf("expected active_org_role owner after PUT, got %q", activeRole.String)
	}

	// DELETE /auth/orgs/active — clear it. This must actually clear the row.
	delReq := httptest.NewRequest(http.MethodDelete, "/auth/orgs/active", nil)
	delReq.Header.Set("Origin", origin)
	delReq.Header.Set("X-CSRF-Token", csrf)
	delReq.AddCookie(sessionCookie)
	delReq.AddCookie(csrfCookie)
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /auth/orgs/active: expected 200, got %d", delRec.Code)
	}

	if err := db.QueryRow(testdb.SQL(db, "SELECT active_org_id FROM sessions WHERE id=?"), login.Session.ID).
		Scan(&activeOrgID); err != nil {
		t.Fatalf("query session after clear: %v", err)
	}
	if activeOrgID.Valid {
		t.Errorf("expected active_org_id NULL after DELETE, got %q", activeOrgID.String)
	}
}
