package service

import (
	"context"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

func TestChallengeCodeHashBindsRowID(t *testing.T) {
	cfg := defaultTestConfig()
	a := cfg.hashChallengeCode("challenge-a", "123456")
	b := cfg.hashChallengeCode("challenge-b", "123456")
	if a == b {
		t.Fatal("the same code for two rows hashed to the same value")
	}
	if !cfg.verifyChallengeCode("challenge-a", "123456", a) {
		t.Fatal("code rejected for its own row")
	}
	if cfg.verifyChallengeCode("challenge-b", "123456", a) {
		t.Fatal("code accepted for another row's hash")
	}
	if cfg.verifyChallengeCode("challenge-a", "654321", a) {
		t.Fatal("wrong code accepted")
	}

	legacy := hashOTP("123456", cfg.OTPPepper)
	if !cfg.verifyChallengeCode("challenge-a", "123456", legacy) {
		t.Fatal("code stored before row binding rejected")
	}
	if cfg.verifyChallengeCode("challenge-a", "654321", legacy) {
		t.Fatal("wrong code accepted against a pre-binding hash")
	}

	rotated := cfg
	rotated.PreviousOTPPepper = cfg.OTPPepper
	rotated.OTPPepper = []byte("a-different-otp-pepper-for-rotation!!")
	if !rotated.verifyChallengeCode("challenge-a", "123456", a) {
		t.Fatal("code hashed under the previous pepper rejected during rotation")
	}
}

// The regression: token_hash is UNIQUE, and two live challenges that drew the
// same six-digit code used to store the same HMAC, so the second insert failed.
func TestTwoFactorChallengesWithTheSameCodeBothStore(t *testing.T) {
	f := newPasswordTransactionFixture(t)
	ctx := context.Background()
	cfg := defaultTestConfig()
	now := time.Now().UTC()
	newToken := func(id, hash string) *domain.VerificationToken {
		return &domain.VerificationToken{ID: id, UserID: &f.userID, Email: "user@example.com", Type: domain.TokenTwoFactor,
			TokenHash: hash, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	}

	if err := f.tokens.Create(ctx, newToken("00000000-0000-4000-8000-0000000000a1", hashOTP("424242", cfg.OTPPepper))); err != nil {
		t.Fatal(err)
	}
	if err := f.tokens.Create(ctx, newToken("00000000-0000-4000-8000-0000000000a2", hashOTP("424242", cfg.OTPPepper))); err == nil {
		t.Fatal("bare code hashes: second insert succeeded; want the unique-constraint collision this change removes")
	}

	for _, id := range []string{"00000000-0000-4000-8000-0000000000b1", "00000000-0000-4000-8000-0000000000b2"} {
		if err := f.tokens.Create(ctx, newToken(id, cfg.hashChallengeCode(id, "424242"))); err != nil {
			t.Fatalf("row-bound hash for %s: %v", id, err)
		}
	}
}

func newCodeHashTwoFactorService(t *testing.T) (*passwordTransactionFixture, *TwoFactorService, *testutil.MockMailer, Config) {
	t.Helper()
	f := newPasswordTransactionFixture(t)
	cfg := defaultTestConfig()
	cfg.DisableTwoFactorChallengeBinding = true
	cfg.TwoFactorCodeTTL = 5 * time.Minute
	mail := &testutil.MockMailer{}
	sessions := NewSessionService(f.db, f.sessions, &testutil.MockTokenGen{Length: 32}, DefaultSessionConfig())
	return f, NewTwoFactorService(f.db, f.users, f.sessions, f.tokens, f.hasher, mail, nil, cfg, sessions), mail, cfg
}

func TestTwoFactorChallengeStoresRowBoundHash(t *testing.T) {
	f, svc, mail, cfg := newCodeHashTwoFactorService(t)
	ctx := context.Background()

	challenge, err := svc.Challenge(ctx, f.userID)
	if err != nil {
		t.Fatal(err)
	}
	code := testutil.GetLastVerificationCode(mail)
	token, err := f.tokens.GetByID(ctx, challenge.ID)
	if err != nil || token == nil {
		t.Fatalf("load challenge: %+v, %v", token, err)
	}
	if token.TokenHash != cfg.hashChallengeCode(token.ID, code) {
		t.Fatal("challenge not stored under its row-bound hash")
	}

	if _, err := svc.Resend(ctx, api.ResendTwoFactorInput{ChallengeID: challenge.ID}); err != nil {
		t.Fatalf("Resend: %v", err)
	}
	resent := testutil.GetLastVerificationCode(mail)
	token, err = f.tokens.GetByID(ctx, challenge.ID)
	if err != nil || token == nil {
		t.Fatalf("reload challenge: %+v, %v", token, err)
	}
	if token.TokenHash != cfg.hashChallengeCode(token.ID, resent) {
		t.Fatal("resent code not stored under its row-bound hash")
	}

	if _, err := svc.Verify(ctx, api.VerifyTwoFactorInput{ChallengeID: challenge.ID, Code: resent}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// A code mailed before the upgrade, or by an older node during a rolling
// deploy, is stored as the bare HMAC and must still verify.
func TestTwoFactorVerifyAcceptsCodeStoredBeforeRowBinding(t *testing.T) {
	f, svc, mail, cfg := newCodeHashTwoFactorService(t)
	ctx := context.Background()

	challenge, err := svc.Challenge(ctx, f.userID)
	if err != nil {
		t.Fatal(err)
	}
	code := testutil.GetLastVerificationCode(mail)
	if _, err := f.db.ExecContext(ctx, "UPDATE verification_tokens SET token_hash = $1 WHERE id = $2", hashOTP(code, cfg.OTPPepper), challenge.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Verify(ctx, api.VerifyTwoFactorInput{ChallengeID: challenge.ID, Code: code}); err != nil {
		t.Fatalf("Verify with a pre-binding hash: %v", err)
	}
}
