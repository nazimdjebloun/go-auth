package integration_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/internal/testdb"

	goauth "github.com/nazimdjebloun/go-auth"
	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/port"
)

// openOrgAdminAuth is openOrgAuth (see org_test.go) plus audit logging
// enabled — the admin-org tests need both: organizations, to have something
// to act on, and audit, to assert on the admin.org.* events those actions
// publish.
func openOrgAdminAuth(t *testing.T, db *sql.DB, mailer port.Mailer) *goauth.Auth {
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
		goauth.WithOrganizations(goauth.OrganizationConfig{Enabled: true}),
		goauth.WithAudit(goauth.AuditConfig{Enabled: true}),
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

func TestAdmin_ListUsers_DormancyFilters(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	dormant, err := a.Register(ctx, api.RegisterInput{Email: "dormant@example.com", Password: "Passw0rd!", Name: "Dormant"})
	if err != nil {
		t.Fatal(err)
	}
	active, err := a.Register(ctx, api.RegisterInput{Email: "active@example.com", Password: "Passw0rd!", Name: "Active"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Register(ctx, api.RegisterInput{Email: "never@example.com", Password: "Passw0rd!", Name: "Never"}); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().UTC()
	dormantSince := cutoff.Add(-30 * 24 * time.Hour)
	stillActive := cutoff.Add(1 * time.Hour)
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET last_login_at = ? WHERE id = ?"), dormantSince, dormant.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET last_login_at = ? WHERE id = ?"), stillActive, active.User.ID); err != nil {
		t.Fatal(err)
	}

	// NeverLoggedIn: only "never" (dormant/active both have a last_login_at).
	yes := true
	neverResult, err := a.Services().Admin.ListUsers(ctx, api.AdminListUsersInput{
		ActorID: admin.User.ID, Limit: 10, NeverLoggedIn: &yes,
	})
	if err != nil {
		t.Fatal(err)
	}
	// "never" plus the admin actor itself — neither has ever logged in.
	if len(neverResult.Users) != 2 {
		t.Fatalf("expected 2 never-logged-in users, got %d", len(neverResult.Users))
	}

	// LastLoginBefore cutoff: only "dormant" (logged in before cutoff) — not
	// "active" (logged in after), not "never" (LastLoginBefore excludes NULLs).
	dormantResult, err := a.Services().Admin.ListUsers(ctx, api.AdminListUsersInput{
		ActorID: admin.User.ID, Limit: 10, LastLoginBefore: &cutoff,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dormantResult.Users) != 1 || dormantResult.Users[0].ID != dormant.User.ID {
		t.Fatalf("expected only dormant user, got %+v", dormantResult.Users)
	}
}

func TestAdmin_GetRegistrationTrend(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin2@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	today := time.Now().UTC()
	twoDaysAgo := today.Add(-48 * time.Hour)
	if _, err := a.Register(ctx, api.RegisterInput{Email: "regtrend1@example.com", Password: "Passw0rd!", Name: "One"}); err != nil {
		t.Fatal(err)
	}
	u2, err := a.Register(ctx, api.RegisterInput{Email: "regtrend2@example.com", Password: "Passw0rd!", Name: "Two"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET created_at = ? WHERE id = ?"), twoDaysAgo, u2.User.ID); err != nil {
		t.Fatal(err)
	}

	counts, err := a.Services().Admin.GetRegistrationTrend(ctx, api.GetRegistrationTrendInput{
		ActorID: admin.User.ID,
		From:    twoDaysAgo.Add(-time.Hour),
		To:      today.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 2 {
		t.Fatalf("expected 2 day buckets (today + two days ago), got %d: %+v", len(counts), counts)
	}
	var total int
	for _, c := range counts {
		total += c.Count
	}
	// admin + u1 + u2 = 3 registrations across the two buckets.
	if total != 3 {
		t.Fatalf("expected 3 total registrations, got %d: %+v", total, counts)
	}
}

func TestAdmin_GetLoginActivity(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin3@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}
	u1, err := a.Register(ctx, api.RegisterInput{Email: "loginuser@example.com", Password: "Passw0rd!", Name: "LoginUser"})
	if err != nil {
		t.Fatal(err)
	}

	// Register itself only emits user.registered, not login.success — log in
	// explicitly to produce the event this test checks for.
	if _, err := a.Login(ctx, api.LoginInput{Email: "loginuser@example.com", Password: "Passw0rd!"}); err != nil {
		t.Fatal(err)
	}
	// Audit events are published asynchronously (ServiceConfig's default
	// FlushInterval is 100ms) — wait for the batch to land before querying.
	time.Sleep(200 * time.Millisecond)

	now := time.Now().UTC()
	perUser, err := a.Services().Admin.GetLoginActivity(ctx, api.GetLoginActivityInput{
		ActorID: admin.User.ID,
		UserID:  &u1.User.ID,
		From:    now.Add(-time.Hour),
		To:      now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	var perUserTotal int
	for _, c := range perUser {
		perUserTotal += c.Count
	}
	if perUserTotal != 1 {
		t.Fatalf("expected 1 login for u1, got %d: %+v", perUserTotal, perUser)
	}

	global, err := a.Services().Admin.GetLoginActivity(ctx, api.GetLoginActivityInput{
		ActorID: admin.User.ID,
		From:    now.Add(-time.Hour),
		To:      now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	var globalTotal int
	for _, c := range global {
		globalTotal += c.Count
	}
	if globalTotal != 1 {
		t.Fatalf("expected 1 global login, got %d: %+v", globalTotal, global)
	}
}

func TestAdmin_ListSessions_FilterByIP(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin4@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Register(ctx, api.RegisterInput{Email: "sessionuser1@example.com", Password: "Passw0rd!", Name: "One"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Register(ctx, api.RegisterInput{Email: "sessionuser2@example.com", Password: "Passw0rd!", Name: "Two"}); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Login(ctx, api.LoginInput{Email: "sessionuser1@example.com", Password: "Passw0rd!", IP: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Login(ctx, api.LoginInput{Email: "sessionuser2@example.com", Password: "Passw0rd!", IP: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}

	ip := "10.0.0.1"
	result, err := a.Services().Admin.ListSessions(ctx, api.AdminListSessionsInput{
		ActorID: admin.User.ID, IP: &ip,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Sessions) != 1 || result.Sessions[0].IP != "10.0.0.1" {
		t.Fatalf("expected exactly 1 session from 10.0.0.1, got %+v", result.Sessions)
	}

	// Search substring-matches IP too, same as the IP filter but fuzzy.
	search := "10.0.0.2"
	searched, err := a.Services().Admin.ListSessions(ctx, api.AdminListSessionsInput{
		ActorID: admin.User.ID, Search: &search,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(searched.Sessions) != 1 || searched.Sessions[0].IP != "10.0.0.2" {
		t.Fatalf("expected exactly 1 session matching search 10.0.0.2, got %+v", searched.Sessions)
	}
}

func TestAdmin_BulkBanUsers(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin5@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	u1, err := a.Register(ctx, api.RegisterInput{Email: "bulk1@example.com", Password: "Passw0rd!", Name: "One"})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := a.Register(ctx, api.RegisterInput{Email: "bulk2@example.com", Password: "Passw0rd!", Name: "Two"})
	if err != nil {
		t.Fatal(err)
	}

	result, err := a.Services().Admin.BulkBanUsers(ctx, api.BulkUserActionInput{
		UserIDs: []string{u1.User.ID, u2.User.ID, "nonexistent"}, ActorID: admin.User.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Succeeded) != 2 {
		t.Fatalf("expected 2 succeeded, got %+v", result.Succeeded)
	}
	if len(result.Failed) != 1 || result.Failed[0].UserID != "nonexistent" {
		t.Fatalf("expected 1 failure for nonexistent, got %+v", result.Failed)
	}

	var isBanned bool
	if err := db.QueryRowContext(ctx, testdb.SQL(db, "SELECT is_banned FROM users WHERE id = ?"), u1.User.ID).Scan(&isBanned); err != nil {
		t.Fatal(err)
	}
	if !isBanned {
		t.Error("expected u1 to be banned in the database")
	}
}

func TestAdmin_ListAuditLogs_DeviceTypeAndMultiEventType(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin6@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := a.Register(ctx, api.RegisterInput{Email: "mobileuser@example.com", Password: "Passw0rd!", Name: "Mobile"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Register(ctx, api.RegisterInput{Email: "deskuser@example.com", Password: "Passw0rd!", Name: "Desk"}); err != nil {
		t.Fatal(err)
	}

	mobileUA := "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
	desktopUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

	if _, err := a.Login(ctx, api.LoginInput{Email: "mobileuser@example.com", Password: "Passw0rd!", UserAgent: mobileUA}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Login(ctx, api.LoginInput{Email: "deskuser@example.com", Password: "Passw0rd!", UserAgent: desktopUA}); err != nil {
		t.Fatal(err)
	}
	waitAuditCount(t, db, "SELECT COUNT(*) FROM audit_log WHERE event_type IN ('user.registered', 'login.success')", 5)

	deviceType := "mobile"
	result, err := a.Services().Admin.ListAuditLogs(ctx, api.AdminListAuditLogsInput{
		ActorID: admin.User.ID, EventTypes: []string{"login.success"}, DeviceType: &deviceType,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 1 {
		t.Fatalf("expected 1 mobile login.success event, got %d: %+v", len(result.Events), result.Events)
	}

	// Multi-value event type: registrations (3) + logins (2) in one call,
	// nothing else.
	multi, err := a.Services().Admin.ListAuditLogs(ctx, api.AdminListAuditLogsInput{
		ActorID: admin.User.ID, EventTypes: []string{"user.registered", "login.success"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(multi.Events) != 5 {
		t.Fatalf("expected 5 events (3 registrations + 2 logins), got %d: %+v", len(multi.Events), multi.Events)
	}
}

func TestAdmin_ListAuditLogs_ResolvesActorAndTargetEmails(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "admin7@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}
	target, err := a.Register(ctx, api.RegisterInput{Email: "bantarget@example.com", Password: "Passw0rd!", Name: "Target"})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Services().Admin.BanUser(ctx, api.BanUserInput{UserID: target.User.ID, ActorID: admin.User.ID}); err != nil {
		t.Fatal(err)
	}
	waitAuditCount(t, db, "SELECT COUNT(*) FROM audit_log WHERE event_type = 'admin.user.banned'", 1)

	bannedType := "admin.user.banned"
	result, err := a.Services().Admin.ListAuditLogs(ctx, api.AdminListAuditLogsInput{
		ActorID: admin.User.ID, EventTypes: []string{bannedType},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 1 {
		t.Fatalf("expected 1 admin.user.banned event, got %d: %+v", len(result.Events), result.Events)
	}
	if result.Events[0].TargetEmail == nil || *result.Events[0].TargetEmail != "bantarget@example.com" {
		t.Fatalf("expected TargetEmail bantarget@example.com, got %+v", result.Events[0].TargetEmail)
	}
}

func TestAdmin_DeleteOrg_ByNonMemberAdmin_PublishesAdminEvent(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAdminAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "orgadmin@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	owner, err := a.Register(ctx, api.RegisterInput{Email: "orgowner@example.com", Password: "Passw0rd!", Name: "Owner"})
	if err != nil {
		t.Fatal(err)
	}
	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{Name: "Acme Inc", Slug: "acme-inc", OwnerID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}

	// admin is a platform admin but not a member of org — self-service
	// DeleteOrg would reject this with ErrOrgMemberNotFound.
	if err := a.Services().AdminOrg.AdminDeleteOrg(ctx, api.AdminOrgActionInput{OrgID: org.ID, ActorID: admin.User.ID}); err != nil {
		t.Fatalf("AdminDeleteOrg failed for a non-member platform admin: %v", err)
	}

	if got, err := a.Services().AdminOrg.AdminGetOrg(ctx, api.AdminGetOrgInput{OrgID: org.ID, ActorID: admin.User.ID}); err != domain.ErrOrgNotFound {
		t.Fatalf("expected the org to be gone (ErrOrgNotFound), got %+v, err=%v", got, err)
	}

	// Audit events flush asynchronously (ServiceConfig's default
	// FlushInterval is 100ms).
	time.Sleep(200 * time.Millisecond)

	result, err := a.Services().Admin.ListAuditLogs(ctx, api.AdminListAuditLogsInput{
		ActorID: admin.User.ID, EventTypes: []string{"admin.org.deleted"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 1 {
		t.Fatalf("expected 1 admin.org.deleted event, got %d: %+v", len(result.Events), result.Events)
	}
	var meta map[string]any
	if err := json.Unmarshal(result.Events[0].Metadata, &meta); err != nil {
		t.Fatalf("failed to unmarshal event metadata: %v", err)
	}
	if meta["orgName"] != "Acme Inc" {
		t.Fatalf("expected metadata.orgName = Acme Inc (snapshotted before the row was deleted), got %v", meta)
	}
}

func TestAdmin_AddMember_RecoversOrgWithNoRemainingOwner(t *testing.T) {
	db, closeDB := newTestDB(t)
	defer closeDB()
	a := openOrgAdminAuth(t, db, &testMailer{})
	defer closeAuth(t, a)
	ctx := context.Background()

	admin, err := a.Register(ctx, api.RegisterInput{Email: "recoveryadmin@example.com", Password: "Passw0rd!", Name: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "UPDATE users SET role = 'admin' WHERE id = ?"), admin.User.ID); err != nil {
		t.Fatal(err)
	}

	owner, err := a.Register(ctx, api.RegisterInput{Email: "orphanowner@example.com", Password: "Passw0rd!", Name: "Owner"})
	if err != nil {
		t.Fatal(err)
	}
	org, err := a.Trusted().Org.CreateOrg(ctx, api.CreateOrgInput{Name: "Orphan Co", Slug: "orphan-co", OwnerID: owner.User.ID})
	if err != nil {
		t.Fatal(err)
	}

	// Simulates the owner's account being deleted through a path that
	// doesn't go through OrgService's own guarded RemoveMember (which would
	// refuse to remove an org's last owner) — e.g. a direct account
	// deletion elsewhere in the system. The org is left with no members at
	// all and is otherwise unmanageable by anyone.
	if _, err := db.ExecContext(ctx, testdb.SQL(db, "DELETE FROM organization_members WHERE org_id = ? AND user_id = ?"), org.ID, owner.User.ID); err != nil {
		t.Fatal(err)
	}
	members, err := a.Services().AdminOrg.AdminListOrgMembers(ctx, api.AdminListOrgMembersInput{OrgID: org.ID, ActorID: admin.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(members.Members) != 0 {
		t.Fatalf("expected the org to be memberless, got %+v", members)
	}

	newOwner, err := a.Register(ctx, api.RegisterInput{Email: "neworgowner@example.com", Password: "Passw0rd!", Name: "New Owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Services().AdminOrg.AdminAddMember(ctx, api.AdminAddMemberInput{
		OrgID: org.ID, UserID: newOwner.User.ID, Role: "owner", ActorID: admin.User.ID,
	}); err != nil {
		t.Fatalf("AdminAddMember failed to recover the orphaned org: %v", err)
	}

	m, err := a.Trusted().Org.GetMembership(ctx, api.GetOrgMembershipInput{OrgID: org.ID, UserID: newOwner.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if m.Role != "owner" {
		t.Fatalf("expected the new member to be Owner, got %s", m.Role)
	}
}
