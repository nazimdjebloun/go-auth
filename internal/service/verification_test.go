package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
	"github.com/nazimdjebloun/go-auth/port"
)

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// testOTPPepper must match the pepper the service under test stores codes
// with (see newVerificationConfig) — verification codes are low-entropy OTPs
// kept as HMAC-SHA256(pepper, code), so rows seeded directly need the same MAC.
var testOTPPepper = []byte("test-otp-pepper-32-bytes-long!!!")

func hashOTP(code string) string {
	return hashOTPWith(code, testOTPPepper)
}

// retiredPepperHash is code as a row stored before a secret rotation holds it:
// hashed under a pepper the service no longer has.
func retiredPepperHash(code string) string {
	return hashOTPWith(code, []byte("retired-otp-pepper-32-bytes-long"))
}

func hashOTPWith(code string, pepper []byte) string {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// authErrCode extracts the Code of a *domain.AuthError for test assertions.
// Service methods return error, not *domain.AuthError directly, so tests
// that used to read err.Code need errors.As to get there.
func authErrCode(err error) string {
	var ae *domain.AuthError
	errors.As(err, &ae)
	if ae == nil {
		return ""
	}
	return ae.Code
}

func newVerificationConfig() service.Config {
	return service.Config{
		CommonConfig: service.CommonConfig{
			AppName:  "TestApp",
			TokenTTL: 1 * time.Hour,
		},
		VerificationCodeTTL: 15 * time.Minute,
		URLValidator:        &port.URLValidator{AllowHTTP: true},
		OTPPepper:           testOTPPepper,
	}
}

func createVerifiedUser(users *testutil.MockUserRepo, email string) *domain.User {
	user := &domain.User{
		ID:         "user-" + email,
		Email:      email,
		Name:       "Test User",
		Role:       domain.RoleUser,
		IsVerified: true,
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	}
	if err := users.Create(context.Background(), user); err != nil {
		panic(err)
	}
	return user
}

func createUnverifiedUser(users *testutil.MockUserRepo, email string) *domain.User {
	user := &domain.User{
		ID:         "user-" + email,
		Email:      email,
		Name:       "Test User",
		Role:       domain.RoleUser,
		IsVerified: false,
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	}
	if err := users.Create(context.Background(), user); err != nil {
		panic(err)
	}
	return user
}

type alreadyClaimedTokenRepo struct {
	*testutil.MockTokenRepo
}

func (r *alreadyClaimedTokenRepo) ConsumeIfValid(context.Context, storage.ConsumeTokenInput) (bool, error) {
	return false, nil
}

// ─── SendVerification ──────────────────────────────────────────────

func TestSendVerification_HappyPath(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected Sent=true on a first send")
	}
	if result.ExpiresAt.IsZero() {
		t.Fatal("expected ExpiresAt to be set")
	}

	if len(mailer.Calls) != 1 {
		t.Fatalf("expected 1 mailer call, got %d", len(mailer.Calls))
	}
	if mailer.Calls[0].To != "test@example.com" {
		t.Fatalf("expected mail to test@example.com, got %s", mailer.Calls[0].To)
	}
	if mailer.Calls[0].Subject != "Verify your email - TestApp" {
		t.Fatalf("unexpected subject: %s", mailer.Calls[0].Subject)
	}
	// A mailer reads the code from the data the email was rendered from,
	// with no parsing of the body.
	msg := mailer.Calls[0]
	data, ok := msg.Data.(port.VerificationData)
	if !ok || msg.Kind() != port.TemplateVerification {
		t.Fatalf("message carries %T (kind %q), want VerificationData", msg.Data, msg.Kind())
	}
	if data.Code == "" || !strings.Contains(msg.Text, data.Code) || data.ExpiresIn != cfg.VerificationCodeTTL {
		t.Fatalf("data %+v does not match the rendered email:\n%s", data, msg.Text)
	}
}

func TestSendVerification_NilMailer(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, nil, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	_, err := svc.SendVerification(context.Background(), user)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "email_not_configured" {
		t.Fatalf("expected email_not_configured, got %s", authErrCode(err))
	}
}

func TestSendVerification_MailerError(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{
		SendFn: func(_ context.Context, _ port.Message) error {
			return domain.NewError("email_failed", "smtp error")
		},
	}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	_, err := svc.SendVerification(context.Background(), user)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "email_failed" {
		t.Fatalf("expected email_failed, got %s", authErrCode(err))
	}
}

// The three tests below pin the reused/throttled paths, which report
// themselves only through api.VerificationResult.Sent — a nil error covers a real
// send and a deliberate skip alike, so Sent is the assertion that separates
// them. Each also checks the mailer call count, so a regression that starts
// mailing on every request fails here rather than at someone's SMTP quota.

func TestSendVerification_ReusesOutstandingCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	now := time.Now().UTC()
	outstanding := now.Add(15 * time.Minute)
	if err := tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-live",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashToken("LIVE123"),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: outstanding,
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if result.Sent {
		t.Fatal("expected Sent=false while a usable code is outstanding")
	}
	if !result.ExpiresAt.Equal(outstanding) {
		t.Fatalf("expected the outstanding code's expiry %v, got %v", outstanding, result.ExpiresAt)
	}
	if len(mailer.Calls) != 0 {
		t.Fatalf("expected no mail for a reused code, got %d", len(mailer.Calls))
	}
}

func TestSendVerification_ThrottlesInsideResendInterval(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	cfg.VerificationResendInterval = 1 * time.Minute
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	// Spent, so not reusable — the throttle is what has to hold here.
	now := time.Now().UTC()
	usedAt := now.Add(-5 * time.Second)
	if err := tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-spent",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashToken("SPENT12"),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
		UsedAt:    &usedAt,
		CreatedAt: now.Add(-10 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if result.Sent {
		t.Fatal("expected Sent=false inside the resend interval")
	}
	if len(mailer.Calls) != 0 {
		t.Fatalf("expected no mail inside the resend interval, got %d", len(mailer.Calls))
	}
}

func TestSendVerification_NegativeIntervalDisablesThrottle(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	cfg.VerificationResendInterval = -time.Second
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	// Spent moments ago: throttled under any non-negative interval, mailed
	// with the explicit opt-out.
	now := time.Now().UTC()
	usedAt := now.Add(-5 * time.Second)
	if err := tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-spent",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashToken("SPENT12"),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
		UsedAt:    &usedAt,
		CreatedAt: now.Add(-10 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected Sent=true with the throttle opted out")
	}
	if len(mailer.Calls) != 1 {
		t.Fatalf("expected 1 mailer call, got %d", len(mailer.Calls))
	}
}

func TestSendVerification_MailsAgainOnceCodeIsSpentAndIntervalPassed(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	cfg.VerificationResendInterval = 1 * time.Minute
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	now := time.Now().UTC()
	if err := tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-expired",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashToken("OLD1234"),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(-1 * time.Minute),
		CreatedAt: now.Add(-30 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected Sent=true once the old code expired and the interval passed")
	}
	if len(mailer.Calls) != 1 {
		t.Fatalf("expected 1 mailer call, got %d", len(mailer.Calls))
	}
}

// A failed send used to leave its token row behind, which the next call then
// mistook for an outstanding code — reporting "already sent" about a code that
// was never delivered, for the whole TTL. Sent=false is only trustworthy if a
// stored token implies a send the mailer accepted.
func TestSendVerification_FailedSendLeavesNoOutstandingCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}

	failing := true
	mailer := &testutil.MockMailer{
		SendFn: func(_ context.Context, _ port.Message) error {
			if failing {
				return domain.NewError("email_failed", "smtp auth rejected")
			}
			return nil
		},
	}

	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)
	user := createUnverifiedUser(users, "test@example.com")

	if _, err := svc.SendVerification(context.Background(), user); err == nil {
		t.Fatal("expected the first send to fail")
	}

	// Mailer recovers; the user asks again.
	failing = false
	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("second send failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected a real send after the failed one, got Sent=false — the undelivered token was reused")
	}
	if len(mailer.Calls) != 2 {
		t.Fatalf("expected 2 mailer calls (one failed, one real), got %d", len(mailer.Calls))
	}
}

// ─── VerifyEmail ───────────────────────────────────────────────────

func TestVerifyEmail_HappyPath(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	code := "ABC123"
	now := time.Now().UTC()
	token := &domain.VerificationToken{
		ID:        "tok-1",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP(code),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := tokens.Create(context.Background(), token); err != nil {
		t.Fatal(err)
	}

	verifiedUser, err := svc.VerifyEmail(context.Background(), code)
	if err != nil {
		t.Fatalf("VerifyEmail failed: %v", err)
	}

	if verifiedUser == nil {
		t.Fatal("expected verified user to be returned")
	}
	if !verifiedUser.IsVerified {
		t.Fatal("expected user to be verified")
	}
	if verifiedUser.VerifiedAt == nil {
		t.Fatal("expected VerifiedAt to be set")
	}

	stored, _ := tokens.GetByHash(context.Background(), hashOTP(code))
	if stored.UsedAt == nil {
		t.Fatal("expected token to be marked used")
	}
}

func TestVerifyEmail_InvalidCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	_, err := svc.VerifyEmail(context.Background(), "NONEXISTENT")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "code_invalid" {
		t.Fatalf("expected code_invalid, got %s", authErrCode(err))
	}
}

func TestVerifyEmail_AlreadyUsed(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	code := "ABC123"
	now := time.Now().UTC()
	usedAt := now.Add(-1 * time.Minute)
	token := &domain.VerificationToken{
		ID:        "tok-1",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP(code),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
		UsedAt:    &usedAt,
	}
	if err := tokens.Create(context.Background(), token); err != nil {
		t.Fatal(err)
	}

	_, err := svc.VerifyEmail(context.Background(), code)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "code_used" && authErrCode(err) != "code_expired" {
		t.Fatalf("expected code_used or code_expired, got %s", authErrCode(err))
	}
}

func TestVerifyEmail_ConcurrentClaimLosesWithoutUpdatingUser(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := &alreadyClaimedTokenRepo{MockTokenRepo: testutil.NewMockTokenRepo()}
	gen := &testutil.MockTokenGen{Length: 32}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, nil, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "race@example.com")
	code := "ABC123"
	if err := tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-race",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP(code),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	verified, err := svc.VerifyEmail(context.Background(), code)
	if verified != nil {
		t.Fatalf("expected no verified user after losing token claim, got %+v", verified)
	}
	if authErrCode(err) != "code_used" {
		t.Fatalf("expected code_used, got %s", authErrCode(err))
	}
	stored, getErr := users.GetByID(context.Background(), user.ID)
	if getErr != nil {
		t.Fatal(getErr)
	}
	if stored.IsVerified {
		t.Fatal("user was verified even though another request claimed the token")
	}
}

func TestVerifyEmail_Expired(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	code := "ABC123"
	now := time.Now().UTC()
	token := &domain.VerificationToken{
		ID:        "tok-1",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP(code),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(-1 * time.Hour),
	}
	checkTestErrors(t).noError(tokens.Create(context.Background(), token))

	_, err := svc.VerifyEmail(context.Background(), code)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "code_expired" {
		t.Fatalf("expected code_expired, got %s", authErrCode(err))
	}
}

// Email verification finds a code by its hash, so a code stored under a
// retired pepper is not found at all: invalid, whatever RotatedAt says.
func TestVerifyEmail_RetiredPepperCodeIsInvalid(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	cfg.SecretRotatedAt = time.Now().UTC()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "stale@example.com")

	code := "ABC123"
	now := time.Now().UTC()
	checkTestErrors(t).noError(tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-stale",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: retiredPepperHash(code),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
		CreatedAt: now.Add(-time.Hour),
	}))

	_, err := svc.VerifyEmail(context.Background(), code)
	if authErrCode(err) != "code_invalid" {
		t.Fatalf("expected code_invalid, got %v", err)
	}
}

func TestSendVerification_ReplacesStaleLiveCode(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	cfg.SecretRotatedAt = time.Now().UTC()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "stale-reuse@example.com")

	// Live but rotation-stale: reusing it would hand back a dead code that
	// VerifyEmail can only answer expired to.
	now := time.Now().UTC()
	checkTestErrors(t).noError(tokens.Create(context.Background(), &domain.VerificationToken{
		ID:        "tok-stale-live",
		UserID:    &user.ID,
		Email:     user.Email,
		TokenHash: hashOTP("OLD12345"),
		Type:      domain.TokenVerifyEmail,
		ExpiresAt: now.Add(15 * time.Minute),
		CreatedAt: now.Add(-time.Hour),
	}))

	result, err := svc.SendVerification(context.Background(), user)
	if err != nil {
		t.Fatalf("SendVerification failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected Sent=true with a fresh code after rotation, got a stale reuse")
	}
	if len(mailer.Calls) != 1 {
		t.Fatalf("expected 1 mailer call, got %d", len(mailer.Calls))
	}
}

// ─── ResendVerification ────────────────────────────────────────────

func TestResendVerification_HappyPath(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createUnverifiedUser(users, "test@example.com")

	result, err := svc.ResendVerification(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("ResendVerification failed: %v", err)
	}
	if !result.Sent {
		t.Fatal("expected Sent=true on a first send")
	}

	if len(mailer.Calls) != 1 {
		t.Fatalf("expected 1 mailer call, got %d", len(mailer.Calls))
	}
	if mailer.Calls[0].To != "test@example.com" {
		t.Fatalf("expected mail to test@example.com, got %s", mailer.Calls[0].To)
	}
}

func TestResendVerification_UserNotFound(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	_, err := svc.ResendVerification(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "user_not_found" {
		t.Fatalf("expected user_not_found, got %s", authErrCode(err))
	}
}

func TestResendVerification_AlreadyVerified(t *testing.T) {
	users := testutil.NewMockUserRepo()
	tokens := testutil.NewMockTokenRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	mailer := &testutil.MockMailer{}
	cfg := newVerificationConfig()
	svc := service.NewVerificationService(users, tokens, gen, mailer, &testutil.MockTxManager{}, cfg)

	user := createVerifiedUser(users, "test@example.com")

	_, err := svc.ResendVerification(context.Background(), user.ID)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if authErrCode(err) != "email_already_verified" {
		t.Fatalf("expected email_already_verified, got %s", authErrCode(err))
	}
}
