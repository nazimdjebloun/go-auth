package service

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

func TestCreateSession_ReturnsRefreshToken(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	result, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.RefreshToken == "" {
		t.Fatal("expected non-empty refresh token")
	}
}

func TestSessionService_ClockControlsExpiry(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)
	issuedAt := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return issuedAt }

	result, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Session.CreatedAt.Equal(issuedAt) {
		t.Fatalf("CreatedAt = %s, want %s", result.Session.CreatedAt, issuedAt)
	}

	svc.now = func() time.Time { return result.Session.ExpiresAt.Add(time.Nanosecond) }
	if _, err := svc.Validate(context.Background(), result.SessionToken); err != domain.ErrSessionExpired {
		t.Fatalf("Validate after expiry = %v, want ErrSessionExpired", err)
	}
}

func TestSessionService_MaxLifetimeBoundsAccessToken(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	cfg := DefaultSessionConfig()
	cfg.Duration = 24 * time.Hour
	cfg.MaxLifetime = 2 * time.Hour
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, gen, cfg)
	issuedAt := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return issuedAt }
	created, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return issuedAt.Add(cfg.MaxLifetime) }
	if _, err := svc.Validate(context.Background(), created.SessionToken); err != domain.ErrSessionLifetimeExceeded {
		t.Fatalf("Validate at maximum lifetime = %v, want ErrSessionLifetimeExceeded", err)
	}
}

func TestRefreshSession_HappyPath(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatal(err)
	}

	refreshResult, err := svc.RefreshSession(context.Background(), createResult.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if refreshResult.Session == nil {
		t.Fatal("expected session, got nil")
	}
	if refreshResult.Session.UserID != "user-1" {
		t.Fatalf("expected user-1, got %s", refreshResult.Session.UserID)
	}
	if refreshResult.SessionToken == "" {
		t.Fatal("expected new session token")
	}
	if refreshResult.RefreshToken == "" {
		t.Fatal("expected new refresh token")
	}
}

func TestRefreshSession_InvalidToken(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	_, err := svc.RefreshSession(context.Background(), "garbage-token")
	if err != domain.ErrRefreshTokenInvalid {
		t.Fatalf("expected ErrRefreshTokenInvalid, got %v", err)
	}
}

func TestRefreshSession_ExpiredSession(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, gen, SessionConfig{
		CookieName:        "goauth_session",
		RefreshCookieName: "goauth_refresh",
		Duration:          -1 * time.Hour,
		IdleTTL:           7 * 24 * time.Hour,
		RefreshTTL:        -1 * time.Hour,
		Path:              "/",
		Secure:            false,
		SameSite:          http.SameSiteLaxMode,
	})

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.RefreshSession(context.Background(), createResult.RefreshToken)
	if err != domain.ErrRefreshTokenExpired {
		t.Fatalf("expected ErrRefreshTokenExpired, got %v", err)
	}
}

func TestRefreshSession_ExpiredRefreshToken(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, gen, SessionConfig{
		CookieName:        "goauth_session",
		RefreshCookieName: "goauth_refresh",
		Duration:          30 * 24 * time.Hour,
		IdleTTL:           7 * 24 * time.Hour,
		RefreshTTL:        -1 * time.Hour,
		Path:              "/",
		Secure:            false,
		SameSite:          http.SameSiteLaxMode,
	})

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.RefreshSession(context.Background(), createResult.RefreshToken)
	if err != domain.ErrRefreshTokenExpired {
		t.Fatalf("expected ErrRefreshTokenExpired, got %v", err)
	}
}

func TestRefreshSession_ReuseDetection(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionServiceNoGrace(sessions, gen)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshToken := createResult.RefreshToken

	// First refresh succeeds
	firstRefresh, err := svc.RefreshSession(context.Background(), refreshToken)
	if err != nil {
		t.Fatal(err)
	}
	newRefreshToken := firstRefresh.RefreshToken

	// Second refresh with old token triggers reuse detection
	_, err = svc.RefreshSession(context.Background(), refreshToken)
	if err != domain.ErrSessionRevoked {
		t.Fatalf("expected ErrSessionRevoked for reuse, got %v", err)
	}

	// Session was revoked (deleted) — new token also fails
	_, err = svc.RefreshSession(context.Background(), newRefreshToken)
	if err == nil {
		t.Fatal("expected error after session revoked")
	}
}

func TestRefreshSession_ReuseDetection_PublishesAuditEvent(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	auditPub := testutil.NewMockAuditPublisher()
	cfg := DefaultSessionConfig()
	cfg.GraceWindow = 0
	cfg.Audit = auditPub
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, gen, cfg)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshToken := createResult.RefreshToken

	firstRefresh, err := svc.RefreshSession(context.Background(), refreshToken)
	if err != nil {
		t.Fatal(err)
	}
	revokedSessionID := firstRefresh.Session.ID

	// Reuse the old (already-rotated) token — triggers reuse detection.
	_, err = svc.RefreshSession(context.Background(), refreshToken)
	if err != domain.ErrSessionRevoked {
		t.Fatalf("expected ErrSessionRevoked for reuse, got %v", err)
	}

	var reuseEvent *audit.Event
	for i := range auditPub.Events {
		if auditPub.Events[i].Type == audit.EventSessionRefreshReuseDetected {
			reuseEvent = &auditPub.Events[i]
		}
	}
	if reuseEvent == nil {
		t.Fatalf("expected a session.refresh_reuse_detected event, got %+v", auditPub.Events)
	}
	if reuseEvent.Success {
		t.Error("expected reuse event Success=false")
	}
	if reuseEvent.Severity != audit.SeverityCritical {
		t.Errorf("expected SeverityCritical, got %s", reuseEvent.Severity)
	}
	if reuseEvent.ActorID == nil || *reuseEvent.ActorID != "user-1" {
		t.Errorf("expected ActorID user-1, got %+v", reuseEvent.ActorID)
	}
	if reuseEvent.SessionID == nil || *reuseEvent.SessionID != revokedSessionID {
		t.Errorf("expected SessionID %s, got %+v", revokedSessionID, reuseEvent.SessionID)
	}
}

func TestRefreshSession_HappyPath_PublishesRefreshedEvent(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	auditPub := testutil.NewMockAuditPublisher()
	cfg := DefaultSessionConfig()
	cfg.Audit = auditPub
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, gen, cfg)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.RefreshSession(context.Background(), createResult.RefreshToken); err != nil {
		t.Fatal(err)
	}

	var found bool
	for _, e := range auditPub.Events {
		if e.Type == audit.EventSessionRefreshed {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a session.refreshed event, got %+v", auditPub.Events)
	}
}

func TestRefreshSession_RotatesTokens(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionServiceNoGrace(sessions, gen)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshToken := createResult.RefreshToken

	// First refresh with current token succeeds
	firstRefresh, err := svc.RefreshSession(context.Background(), refreshToken)
	if err != nil {
		t.Fatal(err)
	}
	newRefreshToken := firstRefresh.RefreshToken

	// Old token is now a previous hash — triggers reuse detection
	_, err = svc.RefreshSession(context.Background(), refreshToken)
	if err != domain.ErrSessionRevoked {
		t.Fatalf("expected reuse detection for old token, got %v", err)
	}

	// New token no longer works (session was revoked by reuse detection)
	_, err = svc.RefreshSession(context.Background(), newRefreshToken)
	if err == nil {
		t.Fatal("expected error after session revoked")
	}
}

func TestRefreshSession_UpdatedSessionFields(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	origSession := createResult.Session
	origSessionToken := createResult.SessionToken

	origTokenHash := origSession.TokenHash

	refreshResult, err := svc.RefreshSession(context.Background(), createResult.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	newSession := refreshResult.Session
	newSessionToken := refreshResult.SessionToken

	if newSession.ID != origSession.ID {
		t.Fatal("session ID should stay the same")
	}
	if newSession.TokenHash == origTokenHash {
		t.Fatal("token hash should change after refresh")
	}
	if newSession.PreviousRefreshHash == "" {
		t.Fatal("previous refresh hash should be set after refresh")
	}
	if newSession.RefreshRotatedAt == nil {
		t.Fatal("refresh rotated at should be set after refresh")
	}

	// Old session token should no longer work
	_, err = sessions.GetByTokenHash(context.Background(), hashToken(origSessionToken))
	if err != nil {
		t.Fatal(err)
	}

	// New session token should be findable
	stored, err := sessions.GetByTokenHash(context.Background(), hashToken(newSessionToken))
	if err != nil || stored == nil {
		t.Fatal("new session token should be findable in the repo")
	}
}

func TestRefreshSession_DeletedSession(t *testing.T) {
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	createResult, err := svc.Create(context.Background(), api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.RevokeByID(context.Background(), createResult.Session.ID); err != nil {
		t.Fatal(err)
	}

	_, err = svc.RefreshSession(context.Background(), createResult.RefreshToken)
	if err == nil {
		t.Fatal("expected error after session deleted")
	}
}

func TestRefreshSession_ConcurrentRace(t *testing.T) {
	ctx := context.Background()
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := newTestSessionService(sessions, gen)

	createResult, err := svc.Create(ctx, api.CreateSessionInput{
		UserID:    "user-1",
		IP:        "",
		UserAgent: "",
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshToken := createResult.RefreshToken

	var (
		wg   sync.WaitGroup
		ok   int32
		errs int32
	)

	n := 10
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.RefreshSession(ctx, refreshToken)
			if err == nil {
				atomic.AddInt32(&ok, 1)
			} else {
				atomic.AddInt32(&errs, 1)
			}
		}()
	}
	wg.Wait()

	if ok == 0 {
		t.Fatal("expected at least one refresh to succeed")
	}
	if ok > 1 {
		t.Fatalf("expected exactly one refresh to succeed, got %d", ok)
	}
	if int(errs) != n-1 {
		t.Fatalf("expected %d refreshes to fail, got %d", n-1, errs)
	}
}
