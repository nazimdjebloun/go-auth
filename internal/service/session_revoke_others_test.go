package service

import (
	"context"
	"errors"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

func TestRevokeAllExcept_PublishesSessionRevokedAll(t *testing.T) {
	auditPub := testutil.NewMockAuditPublisher()
	svc := newAuditTestSessionService(auditPub)
	ctx := context.Background()

	kept, err := svc.Create(ctx, api.CreateSessionInput{UserID: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, api.CreateSessionInput{UserID: "user-1"}); err != nil {
		t.Fatal(err)
	}
	auditPub.Events = nil

	if err := svc.RevokeAllExcept(ctx, api.RevokeAllSessionsExceptInput{UserID: "user-1", ExceptSessionID: kept.Session.ID}); err != nil {
		t.Fatal(err)
	}

	event := findEvent(auditPub.Events, audit.EventSessionRevokedAll)
	if event == nil {
		t.Fatalf("expected a session.revoked_all event, got %+v", auditPub.Events)
	}
	if event.ActorID == nil || *event.ActorID != "user-1" {
		t.Errorf("ActorID = %+v, want user-1", event.ActorID)
	}
	if event.SessionID != nil {
		t.Errorf("SessionID = %q; the kept session must not be named as the revoked one", *event.SessionID)
	}
	if got := event.Metadata["exceptSessionId"]; got != kept.Session.ID {
		t.Errorf("metadata exceptSessionId = %v, want %s", got, kept.Session.ID)
	}
}

// The revocation and its record commit together: when the record cannot be
// written, no session is revoked.
func TestRevokeAllExcept_AuditFailureKeepsSessions(t *testing.T) {
	f := newPasswordTransactionFixture(t)
	ctx := context.Background()
	cfg := DefaultSessionConfig()
	svc := NewSessionService(f.db, f.sessions, &testutil.MockTokenGen{Length: 32}, cfg)

	kept, err := svc.Create(ctx, api.CreateSessionInput{UserID: f.userID})
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.Create(ctx, api.CreateSessionInput{UserID: f.userID})
	if err != nil {
		t.Fatal(err)
	}

	svc.audit = failingAuditPublisher{}
	if err := svc.RevokeAllExcept(ctx, api.RevokeAllSessionsExceptInput{UserID: f.userID, ExceptSessionID: kept.Session.ID}); !errors.Is(err, errInjectedAuditFailure) {
		t.Fatalf("RevokeAllExcept = %v, want the audit failure", err)
	}
	session, err := f.sessions.GetByID(ctx, other.Session.ID)
	if err != nil || session == nil {
		t.Fatalf("other session after a failed audit write: %+v, %v; want it kept", session, err)
	}
}
