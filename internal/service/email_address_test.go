package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/storage"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

func TestNormalizeEmail(t *testing.T) {
	accepted := []struct{ in, want string }{
		{"user@example.com", "user@example.com"},
		{"  User@Example.COM ", "user@example.com"},
		{"first.last+tag@sub.example.co", "first.last+tag@sub.example.co"},
		{"o'brien@example.com", "o'brien@example.com"},
		{"üser@exämple.com", "üser@exämple.com"},
		{strings.Repeat("a", 64) + "@" + strings.Repeat("b", 185) + ".com", strings.Repeat("a", 64) + "@" + strings.Repeat("b", 185) + ".com"},
	}
	for _, tc := range accepted {
		got, err := normalizeEmail(tc.in)
		if err != nil {
			t.Errorf("normalizeEmail(%q) = %v, want %q", tc.in, err, tc.want)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Every one of these was accepted and stored verbatim before: net/mail
	// parses them, but the address it delivers to differs from the text.
	rejected := []string{
		"",
		"   ",
		"attacker <victim@example.com>",
		"<victim@example.com>",
		"victim@example.com (comment)",
		"attacker@evil.com (ceo@corp.com)",
		"attacker@evil.com (\r\nbcc: x@y.com)",
		"\"victim@example.com\"@evil.com",
		"\"quoted\"@example.com",
		"a b@example.com",
		"user@example.com\r\nBcc: x@y.com",
		"user\x00@example.com",
		"user\x7f@example.com",
		"ceo\u200b@corp.com",     // zero-width space
		"ceo\u202e@corp.com",     // right-to-left override
		"user\u00a0@example.com", // no-break space
		"\xff@example.com",
		"victim@example.com, other@example.com",
		"no-at-sign",
		"@example.com",
		"user@",
		strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com", // 255 bytes
	}
	for _, in := range rejected {
		if got, err := normalizeEmail(in); !errors.Is(err, domain.ErrInvalidEmail) {
			t.Errorf("normalizeEmail(%q) = %q, %v; want ErrInvalidEmail", in, got, err)
		}
	}
}

// A display-name form of a registered address used to create a second
// account for the same mailbox, because uniqueness compares stored text.
func TestRegisterRejectsAddressThatDeliversElsewhere(t *testing.T) {
	users := testutil.NewMockUserRepo()
	sessions := testutil.NewMockSessionRepo()
	gen := &testutil.MockTokenGen{Length: 32}
	svc := NewAuthService(&testutil.MockTxManager{}, users, sessions, testutil.NewMockTokenRepo(), &testutil.MockHasher{}, gen, nil, defaultTestConfig(), newTestSessionService(sessions, gen), nil, nil)
	ctx := context.Background()

	if _, err := svc.Register(ctx, api.RegisterInput{Email: "victim@example.com", Password: "Passw0rd!", Name: "Victim"}); err != nil {
		t.Fatalf("Register victim: %v", err)
	}
	for _, email := range []string{"Attacker <victim@example.com>", "attacker@evil.com (victim@example.com)"} {
		if _, err := svc.Register(ctx, api.RegisterInput{Email: email, Password: "Passw0rd!", Name: "Attacker"}); !errors.Is(err, domain.ErrInvalidEmail) {
			t.Errorf("Register(%q) = %v, want ErrInvalidEmail", email, err)
		}
	}
	if n, err := users.Count(ctx, storage.UserFilter{}); err != nil || n != 1 {
		t.Fatalf("users = %d (%v), want only the victim", n, err)
	}
}

func TestCreateOrgInviteRejectsAddressThatDeliversElsewhere(t *testing.T) {
	orgSvc, inviteSvc := newTestOrgInviteService()
	ctx := context.Background()
	org, err := orgSvc.CreateOrg(ctx, api.CreateOrgInput{Name: "O", Slug: "acme", OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}

	for _, email := range []string{"", "Name <x@example.com>", "x@example.com (y@example.com)"} {
		_, err := inviteSvc.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: org.ID, Email: email, Role: domain.OrgRoleMember, InvitedBy: "owner-1"})
		if !errors.Is(err, domain.ErrInvalidEmail) {
			t.Errorf("CreateOrgInvite(%q) = %v, want ErrInvalidEmail", email, err)
		}
	}

	invite, err := inviteSvc.CreateOrgInvite(ctx, api.CreateOrgInviteInput{OrgID: org.ID, Email: " Mixed@Example.COM ", Role: domain.OrgRoleMember, InvitedBy: "owner-1"})
	if err != nil {
		t.Fatalf("CreateOrgInvite: %v", err)
	}
	if invite.Email != "mixed@example.com" {
		t.Fatalf("invite email = %q, want mixed@example.com", invite.Email)
	}
}

type recordingRecoveryQueue struct{ emails []string }

func (q *recordingRecoveryQueue) Enqueue(_ context.Context, _ storage.RecoveryKind, email string) error {
	q.emails = append(q.emails, email)
	return nil
}

func TestEnqueueRecoveryStoresOnlyCanonicalAddresses(t *testing.T) {
	queue := &recordingRecoveryQueue{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, email := range []string{"<victim@example.com>", "victim@example.com (x)", " Victim@Example.com "} {
		if err := enqueueRecovery(context.Background(), queue, storage.RecoveryPasswordReset, email, log); err != nil {
			t.Fatalf("enqueueRecovery(%q): %v", email, err)
		}
	}
	if len(queue.emails) != 1 || queue.emails[0] != "victim@example.com" {
		t.Fatalf("queued %q, want only victim@example.com", queue.emails)
	}
}
