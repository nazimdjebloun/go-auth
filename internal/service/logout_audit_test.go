package service

import (
	"context"
	"testing"

	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

const logoutFixtureSessionID = "00000000-0000-4000-8000-000000000012"

func newLogoutAuditService(t *testing.T) (*passwordTransactionFixture, *AuthService, *testutil.MockAuditPublisher) {
	t.Helper()
	f := newPasswordTransactionFixture(t)
	auditPub := testutil.NewMockAuditPublisher()
	gen := &testutil.MockTokenGen{Length: 32}
	cfg := defaultTestConfig()
	cfg.Audit = auditPub
	sessCfg := DefaultSessionConfig()
	sessSvc := NewSessionService(f.db, f.sessions, gen, sessCfg)
	svc := NewAuthService(f.db, f.users, f.sessions, f.tokens, f.hasher, gen, nil, cfg, sessSvc, nil, nil)
	svc.AttachAccountSessions(f.sessions)
	return f, svc, auditPub
}

func TestLogoutSession_RecordsActorAndRequest(t *testing.T) {
	f, svc, auditPub := newLogoutAuditService(t)
	if err := svc.LogoutSession(context.Background(), LogoutInput{
		SessionID: logoutFixtureSessionID, UserID: f.userID, IP: "203.0.113.7", UserAgent: "LogoutAgent/1.0",
	}); err != nil {
		t.Fatal(err)
	}
	event := findEvent(auditPub.Events, audit.EventLogout)
	if event == nil {
		t.Fatalf("expected a logout event, got %+v", auditPub.Events)
	}
	if event.ActorID == nil || *event.ActorID != f.userID {
		t.Errorf("ActorID = %v, want %s", event.ActorID, f.userID)
	}
	if event.SessionID == nil || *event.SessionID != logoutFixtureSessionID {
		t.Errorf("SessionID = %v, want %s", event.SessionID, logoutFixtureSessionID)
	}
	if event.IP.String() != "203.0.113.7" || event.UserAgent != "LogoutAgent/1.0" {
		t.Errorf("IP/UserAgent = %v/%q, want the request's", event.IP, event.UserAgent)
	}
	if s, err := f.sessions.GetByID(context.Background(), logoutFixtureSessionID); err != nil || s != nil {
		t.Fatalf("session after logout: %+v %v", s, err)
	}
}

// The trusted Logout(sessionID) has no request; the actor comes from the
// session row, read before it is deleted.
func TestLogout_AttributesSessionOwner(t *testing.T) {
	f, svc, auditPub := newLogoutAuditService(t)
	if err := svc.Logout(context.Background(), logoutFixtureSessionID); err != nil {
		t.Fatal(err)
	}
	event := findEvent(auditPub.Events, audit.EventLogout)
	if event == nil {
		t.Fatalf("expected a logout event, got %+v", auditPub.Events)
	}
	if event.ActorID == nil || *event.ActorID != f.userID {
		t.Errorf("ActorID = %v, want the session owner %s", event.ActorID, f.userID)
	}
}
