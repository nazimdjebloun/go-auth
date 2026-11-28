package service

import (
	"context"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

type recordingLoginHasher struct {
	delegate     *testutil.MockHasher
	compareCalls int
	comparedHash []string
}

func (h *recordingLoginHasher) Hash(password string) (string, error) {
	return h.delegate.Hash(password)
}

func (h *recordingLoginHasher) Compare(password, hash string) error {
	h.compareCalls++
	h.comparedHash = append(h.comparedHash, hash)
	return h.delegate.Compare(password, hash)
}

func TestRegister(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	result, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test User",
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if result.User == nil {
		t.Fatal("Expected user, got nil")
	}
	if result.User.Email != "test@example.com" {
		t.Fatalf("Expected email test@example.com, got %s", result.User.Email)
	}
	if result.Session == nil {
		t.Fatal("Expected session, got nil")
	}
	if result.SessionToken == "" {
		t.Fatal("Expected session token, got empty")
	}
	if result.User.Role != domain.RoleUser {
		t.Fatalf("Expected role user, got %s", result.User.Role)
	}
}

func TestRegisterDuplicateEmail(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)
	checkTestErrors(t).result(svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	}))

	_, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test 2",
	})
	if err == nil {
		t.Fatal("Expected error for duplicate email, got nil")
	}
	if authErrCode(err) != "email_already_exists" {
		t.Fatalf("Expected email_already_exists, got %s", authErrCode(err))
	}
}

func TestRegisterWeakPassword(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	_, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "short",
		Name:     "Test",
	})
	if err == nil {
		t.Fatal("Expected error for weak password, got nil")
	}
}

func TestRegisterInvalidEmail(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	_, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "not-an-email",
		Password: "Passw0rd!",
		Name:     "Test",
	})
	if err == nil {
		t.Fatal("Expected error for invalid email, got nil")
	}
}

func TestRegisterDefaultRole(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	result, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "registered@example.com",
		Password: "Passw0rd!",
		Name:     "User",
	})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if result.User.Role != domain.RoleUser {
		t.Fatalf("Expected role user, got %s", result.User.Role)
	}
}

func TestRegisterInviteOnly(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	cfg := defaultTestConfig()
	cfg.InviteOnly = true

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, cfg, sessSvc, nil, nil)

	_, err := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	})
	if err == nil {
		t.Fatal("Expected error for invite-only mode, got nil")
	}
}

func TestLogin(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	regResult, _ := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	})

	regResult.User.IsVerified = true
	checkTestErrors(t).noError(users.Update(context.Background(), regResult.User))

	result, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		IP:       "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if result.User == nil {
		t.Fatal("Expected user, got nil")
	}
	if result.SessionToken == "" {
		t.Fatal("Expected session token, got empty")
	}
}

func TestLoginWrongPassword(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	regResult, _ := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	})

	regResult.User.IsVerified = true
	checkTestErrors(t).noError(users.Update(context.Background(), regResult.User))

	_, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "test@example.com",
		Password: "wrongpassword",
	})
	if err == nil {
		t.Fatal("Expected error for wrong password, got nil")
	}
}

func TestLoginNonexistentUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	_, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "nobody@example.com",
		Password: "Passw0rd!",
	})
	if err == nil {
		t.Fatal("Expected error for nonexistent user, got nil")
	}
}

func TestLogin_OAuthOnlyUsesSameDummyVerificationAsUnknownEmail(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &recordingLoginHasher{delegate: &testutil.MockHasher{}}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	for _, input := range []api.LoginInput{
		{Email: "missing@example.com", Password: "CandidatePass1!"},
		{Email: "oauth-only@example.com", Password: "CandidatePass1!"},
	} {
		if input.Email == "oauth-only@example.com" {
			if err := users.Create(context.Background(), &domain.User{
				ID:         "oauth-only-user",
				Email:      input.Email,
				Name:       "OAuth Only",
				Role:       domain.RoleUser,
				IsVerified: true,
				CreatedAt:  time.Now().UTC(),
				UpdatedAt:  time.Now().UTC(),
			}); err != nil {
				t.Fatal(err)
			}
		}

		_, err := svc.Login(context.Background(), input)
		if authErrCode(err) != "invalid_credentials" {
			t.Fatalf("Login(%q) error = %v, want invalid_credentials", input.Email, err)
		}
	}

	if hasher.compareCalls != 2 {
		t.Fatalf("dummy Compare calls = %d, want 2", hasher.compareCalls)
	}
	if len(hasher.comparedHash) != 2 || hasher.comparedHash[0] != hasher.comparedHash[1] {
		t.Fatalf("dummy hashes differ between unknown and OAuth-only paths: %q", hasher.comparedHash)
	}
}

func TestLoginUnverifiedUser_WithVerificationDisabled(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	cfg := defaultTestConfig()
	cfg.RequireEmailVerification = false

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, cfg, sessSvc, nil, nil)

	regResult, _ := svc.Register(context.Background(), api.RegisterInput{
		Email:    "unverified@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	})
	if regResult.User.IsVerified {
		t.Fatal("Expected user to remain unverified after register with RequireEmailVerification=false")
	}

	result, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "unverified@example.com",
		Password: "Passw0rd!",
	})
	if err != nil {
		t.Fatalf("Login should succeed when RequireEmailVerification is false: %v", err)
	}
	if result.User == nil {
		t.Fatal("Expected user, got nil")
	}
	if result.SessionToken == "" {
		t.Fatal("Expected session token, got empty")
	}
}

func TestLoginUnverifiedUser_WithVerificationEnabled(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	cfg := defaultTestConfig()
	cfg.RequireEmailVerification = true

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, cfg, sessSvc, nil, nil)

	// Directly create an unverified user (Register would call SendVerification and fail with nil mailer)
	hash, _ := hasher.Hash("Passw0rd!")
	checkTestErrors(t).noError(users.Create(context.Background(), &domain.User{
		ID:           "unverified-user-id",
		Email:        "unverified@example.com",
		PasswordHash: &hash,
		Name:         "Test",
		Role:         domain.RoleUser,
		IsVerified:   false,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}))

	result, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "unverified@example.com",
		Password: "Passw0rd!",
	})
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	if !result.RequiresVerification {
		t.Fatal("Expected RequiresVerification to be true")
	}
	if result.Session != nil {
		t.Fatal("Expected no session for unverified user")
	}
	if result.User == nil {
		t.Fatal("Expected user to be returned")
	}
}

func TestLoginUnverifiedUser_WrongPasswordDoesNotDiscloseAccount(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	cfg := defaultTestConfig()
	cfg.RequireEmailVerification = true
	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, cfg, sessSvc, nil, nil)

	hash, _ := hasher.Hash("Passw0rd!")
	if err := users.Create(context.Background(), &domain.User{
		ID:           "unverified-user-id",
		Email:        "unverified@example.com",
		PasswordHash: &hash,
		Name:         "Test",
		Role:         domain.RoleUser,
		IsVerified:   false,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	result, err := svc.Login(context.Background(), api.LoginInput{
		Email:    "unverified@example.com",
		Password: "wrong-password",
	})
	if result != nil {
		t.Fatalf("expected no account data, got %+v", result)
	}
	if authErrCode(err) != "invalid_credentials" {
		t.Fatalf("expected invalid_credentials, got %s", authErrCode(err))
	}
}

func TestLogout(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	result, _ := svc.Register(context.Background(), api.RegisterInput{
		Email:    "test@example.com",
		Password: "Passw0rd!",
		Name:     "Test",
	})

	err := svc.Logout(context.Background(), result.Session.ID)
	if err != nil {
		t.Fatalf("Logout failed: %v", err)
	}

	_, _, err = svc.ValidateSession(context.Background(), result.SessionToken)
	if err == nil {
		t.Fatal("Expected session to be invalid after logout")
	}
}

func TestDeleteAccount_PasswordRequired(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	err := svc.DeleteAccount(context.Background(), api.DeleteAccountInput{
		UserID:   oauthUser.ID,
		Password: "",
	})
	if err == nil {
		t.Fatal("Expected error for OAuth-only user, got nil")
	}
	if authErrCode(err) != "password_required" {
		t.Fatalf("Expected password_required, got %s", authErrCode(err))
	}
}

func TestRequestDeleteAccount_Success(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	err := svc.RequestDeleteAccount(context.Background(), oauthUser.ID)
	if err != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", err)
	}

	if len(mailer.Calls) != 1 {
		t.Fatalf("Expected 1 email call, got %d", len(mailer.Calls))
	}
	if mailer.Calls[0].To != "oauth@example.com" {
		t.Fatalf("Expected email to oauth@example.com, got %s", mailer.Calls[0].To)
	}
}

func TestRequestDeleteAccount_PasswordUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)

	hash, _ := hasher.Hash("Passw0rd!")
	passwordUser := &domain.User{
		ID:           "password-user-id",
		Email:        "password@example.com",
		PasswordHash: &hash,
		Name:         "Password User",
		Role:         domain.RoleUser,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), passwordUser))

	err := svc.RequestDeleteAccount(context.Background(), passwordUser.ID)
	if err == nil {
		t.Fatal("Expected error for password user, got nil")
	}
	if authErrCode(err) != "password_account" {
		t.Fatalf("Expected password_account, got %s", authErrCode(err))
	}
}

func TestRequestDeleteAccount_NonexistentUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)

	err := svc.RequestDeleteAccount(context.Background(), "nonexistent-id")
	if err == nil {
		t.Fatal("Expected error for nonexistent user, got nil")
	}
	if authErrCode(err) != "user_not_found" {
		t.Fatalf("Expected user_not_found, got %s", authErrCode(err))
	}
}

func TestConfirmDeleteAccount_Success(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)
	svc.AttachAccountDeletion(NewAccountDeletion(&testutil.MockTxManager{}, nil, sessions, users))

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID)
	if reqErr != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", reqErr)
	}

	code := testutil.GetLastVerificationCode(mailer)

	confirmErr := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   code,
	})
	if confirmErr != nil {
		t.Fatalf("ConfirmDeleteAccount failed: %v", confirmErr)
	}

	deleted, _ := users.GetByID(context.Background(), oauthUser.ID)
	if deleted != nil {
		t.Fatal("Expected user to be deleted")
	}
}

func TestConfirmDeleteAccount_InvalidCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	err := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   "INVALID",
	})
	if err == nil {
		t.Fatal("Expected error for invalid code, got nil")
	}
	if authErrCode(err) != "delete_code_invalid" {
		t.Fatalf("Expected delete_code_invalid, got %s", authErrCode(err))
	}
}

func TestConfirmDeleteAccount_ExpiredCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID)
	if reqErr != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", reqErr)
	}

	code := testutil.GetLastVerificationCode(mailer)

	for _, tok := range tokens.List() {
		tok.ExpiresAt = time.Now().UTC().Add(-1 * time.Hour)
	}

	err := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   code,
	})
	if err == nil {
		t.Fatal("Expected error for expired code, got nil")
	}
	if authErrCode(err) != "delete_code_expired" {
		t.Fatalf("Expected delete_code_expired, got %s", authErrCode(err))
	}
}

func TestConfirmDeleteAccount_CodeReuse(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, defaultTestConfig(), sessSvc, nil, nil)
	svc.AttachAccountDeletion(NewAccountDeletion(&testutil.MockTxManager{}, nil, sessions, users))

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID)
	if reqErr != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", reqErr)
	}

	code := testutil.GetLastVerificationCode(mailer)

	err1 := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   code,
	})
	if err1 != nil {
		t.Fatalf("First ConfirmDeleteAccount failed: %v", err1)
	}

	newUser := &domain.User{
		ID:        "new-oauth-user-id",
		Email:     "new-oauth@example.com",
		Name:      "New OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), newUser))

	reqErr2 := svc.RequestDeleteAccount(context.Background(), newUser.ID)
	if reqErr2 != nil {
		t.Fatalf("RequestDeleteAccount for new user failed: %v", reqErr2)
	}

	err2 := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: newUser.ID,
		Code:   code,
	})
	if err2 == nil {
		t.Fatal("Expected error for reused code, got nil")
	}
	// User-scoped HMAC comparison (see ConfirmDeleteAccount): the old code is
	// checked against the new user's own token lineage, not looked up
	// globally by hash, so a code minted for one user and replayed against
	// another is simply unknown — delete_code_invalid, not
	// delete_code_already_used. Same-user reuse still reports already_used.
	if authErrCode(err2) != "delete_code_invalid" {
		t.Fatalf("Expected delete_code_invalid, got %s", authErrCode(err2))
	}
}

func TestConfirmDeleteAccount_StalePepperReturnsExpired(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}
	cfg := defaultTestConfig()
	cfg.SecretRotatedAt = time.Now().UTC()

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, cfg, sessSvc, nil, nil)

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	if reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID); reqErr != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", reqErr)
	}
	code := testutil.GetLastVerificationCode(mailer)
	// The code was issued before the rotation, under the retired pepper.
	for _, tok := range tokens.List() {
		tok.CreatedAt = time.Now().UTC().Add(-time.Hour)
		tok.TokenHash = hashOTP(code, retiredOTPPepper)
	}

	err := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   code,
	})
	if err == nil {
		t.Fatal("Expected error for rotation-stale code, got nil")
	}
	if authErrCode(err) != "delete_code_expired" {
		t.Fatalf("Expected delete_code_expired, got %s", authErrCode(err))
	}
}

func TestRequestDeleteAccount_ReplacesStaleLiveCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	mailer := &testutil.MockMailer{}
	cfg := defaultTestConfig()
	cfg.SecretRotatedAt = time.Now().UTC()

	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, mailer, cfg, sessSvc, nil, nil)
	svc.AttachAccountDeletion(NewAccountDeletion(&testutil.MockTxManager{}, nil, sessions, users))

	oauthUser := &domain.User{
		ID:        "oauth-user-id",
		Email:     "oauth@example.com",
		Name:      "OAuth User",
		Role:      domain.RoleUser,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	checkTestErrors(t).noError(users.Create(context.Background(), oauthUser))

	if reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID); reqErr != nil {
		t.Fatalf("RequestDeleteAccount failed: %v", reqErr)
	}
	for _, tok := range tokens.List() {
		tok.CreatedAt = time.Now().UTC().Add(-time.Hour)
	}

	// The live code is rotation-stale: a second request must mint a fresh one
	// rather than report "already sent" for a code that can never verify.
	if reqErr := svc.RequestDeleteAccount(context.Background(), oauthUser.ID); reqErr != nil {
		t.Fatalf("second RequestDeleteAccount failed: %v", reqErr)
	}
	if len(mailer.Calls) != 2 {
		t.Fatalf("expected 2 mailer calls, got %d", len(mailer.Calls))
	}

	code := testutil.GetLastVerificationCode(mailer)
	if err := svc.ConfirmDeleteAccount(context.Background(), api.ConfirmDeleteAccountInput{
		UserID: oauthUser.ID,
		Code:   code,
	}); err != nil {
		t.Fatalf("ConfirmDeleteAccount with fresh code failed: %v", err)
	}
}

func newAdminLoginService(t *testing.T) *AuthService {
	t.Helper()
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)
	return NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, defaultTestConfig(), sessSvc, nil, nil)
}

func createAdminUser(t *testing.T, svc *AuthService, email, password string, banned bool) {
	t.Helper()
	hash, _ := svc.hasher.Hash(password)
	user := &domain.User{
		ID:           "admin-" + email,
		Email:        email,
		PasswordHash: &hash,
		Name:         "Admin",
		Role:         domain.RoleAdmin,
		IsVerified:   true,
		IsBanned:     banned,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := svc.users.Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create admin user: %v", err)
	}
}

func TestAdminLogin_Success(t *testing.T) {
	svc := newAdminLoginService(t)
	createAdminUser(t, svc, "admin@example.com", "Passw0rd!", false)

	result, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin@example.com",
		Password: "Passw0rd!",
		IP:       "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AdminLogin failed: %v", err)
	}
	if result.User == nil {
		t.Fatal("Expected user, got nil")
	}
	if result.User.Role != domain.RoleAdmin {
		t.Fatalf("Expected admin role, got %s", result.User.Role)
	}
	if result.SessionToken == "" {
		t.Fatal("Expected session token, got empty")
	}
	if result.Session == nil {
		t.Fatal("Expected session, got nil")
	}
}

func TestAdminLogin_DisableAdminTwoFactor_SkipsChallengeWithNoMailer(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	tokens := testutil.NewMockTokenRepo()
	hasher := &testutil.MockHasher{}
	gen := &testutil.MockTokenGen{Length: 32}
	sessSvc := newTestSessionService(sessions, gen)

	cfg := defaultTestConfig()
	cfg.DisableAdminTwoFactor = true
	// twoFactorSvc is real (not nil) so the test actually exercises the flag
	// rather than the already-skipped "no twoFactorSvc at all" path.
	twoFactorSvc := NewTwoFactorService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, nil, nil, cfg, sessSvc)
	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, tokens, hasher, gen, nil, cfg, sessSvc, nil, twoFactorSvc)
	createAdminUser(t, svc, "admin@example.com", "Passw0rd!", false)

	result, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin@example.com",
		Password: "Passw0rd!",
		IP:       "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AdminLogin failed with no mailer configured: %v", err)
	}
	if result.RequiresTwoFactor {
		t.Fatal("DisableAdminTwoFactor should skip the challenge, but RequiresTwoFactor was true")
	}
	if result.SessionToken == "" {
		t.Fatal("expected a session token since the challenge was skipped")
	}
}

func TestAdminLogin_NonAdmin_GenericError(t *testing.T) {
	svc := newAdminLoginService(t)
	hash, _ := svc.hasher.Hash("Passw0rd!")
	user := &domain.User{
		ID:           "user-id",
		Email:        "user@example.com",
		PasswordHash: &hash,
		Name:         "User",
		Role:         domain.RoleUser,
		IsVerified:   true,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := svc.users.Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create user: %v", err)
	}

	result, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "user@example.com",
		Password: "Passw0rd!",
	})
	if err == nil {
		t.Fatal("Expected error for non-admin user, got nil")
	}
	if authErrCode(err) != "invalid_credentials" {
		t.Fatalf("Expected invalid_credentials, got %s", authErrCode(err))
	}
	if result != nil {
		t.Fatal("Expected nil result for non-admin user")
	}
}

func TestAdminLogin_WrongPassword(t *testing.T) {
	svc := newAdminLoginService(t)
	createAdminUser(t, svc, "admin@example.com", "Passw0rd!", false)

	_, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin@example.com",
		Password: "wrongpassword",
	})
	if err == nil {
		t.Fatal("Expected error for wrong password, got nil")
	}
	if authErrCode(err) != "invalid_credentials" {
		t.Fatalf("Expected invalid_credentials, got %s", authErrCode(err))
	}
}

func TestAdminLogin_BannedAdmin(t *testing.T) {
	svc := newAdminLoginService(t)
	createAdminUser(t, svc, "admin@example.com", "Passw0rd!", true)

	_, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin@example.com",
		Password: "Passw0rd!",
	})
	if err == nil {
		t.Fatal("Expected error for banned admin, got nil")
	}
	if authErrCode(err) != "user_banned" {
		t.Fatalf("Expected user_banned, got %s", authErrCode(err))
	}

	result, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin@example.com",
		Password: "wrong-password",
	})
	if result != nil {
		t.Fatalf("expected no account data, got %+v", result)
	}
	if authErrCode(err) != "invalid_credentials" {
		t.Fatalf("Expected invalid_credentials for wrong password, got %s", authErrCode(err))
	}
}

func TestAdminLogin_NonexistentUser(t *testing.T) {
	svc := newAdminLoginService(t)

	_, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "nobody@example.com",
		Password: "Passw0rd!",
	})
	if err == nil {
		t.Fatal("Expected error for nonexistent user, got nil")
	}
	if authErrCode(err) != "invalid_credentials" {
		t.Fatalf("Expected invalid_credentials, got %s", authErrCode(err))
	}
}

func TestAdminLogin_UnverifiedAdmin_RequiresVerification(t *testing.T) {
	svc := newAdminLoginService(t)
	hash, _ := svc.hasher.Hash("Passw0rd!")
	user := &domain.User{
		ID:           "admin-unverified",
		Email:        "admin-unverified@example.com",
		PasswordHash: &hash,
		Name:         "Admin",
		Role:         domain.RoleAdmin,
		IsVerified:   false,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := svc.users.Create(context.Background(), user); err != nil {
		t.Fatalf("failed to create admin user: %v", err)
	}

	cfg := defaultTestConfig()
	cfg.RequireEmailVerification = true
	svc.config = cfg

	result, err := svc.AdminLogin(context.Background(), api.LoginInput{
		Email:    "admin-unverified@example.com",
		Password: "Passw0rd!",
	})
	if err != nil {
		t.Fatalf("AdminLogin for unverified admin should succeed: %v", err)
	}
	if result.User == nil {
		t.Fatal("Expected user, got nil")
	}
	if result.SessionToken != "" || !result.RequiresVerification {
		t.Fatal("unverified admin received a session instead of verification")
	}
}
