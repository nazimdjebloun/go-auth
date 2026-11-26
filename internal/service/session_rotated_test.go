package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sessioncontext"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

// rotatedFixture signs a user in and rotates the refresh token once, as the
// request that wins a concurrent refresh race does.
type rotatedFixture struct {
	svc      *SessionService
	sessions *testutil.MockSessionRepo
	users    *testutil.MockUserRepo
	old      string
	rotated  *api.SessionResult
}

func newRotatedFixture(t *testing.T, grace time.Duration) rotatedFixture {
	t.Helper()
	users := testutil.NewMockUserRepo()
	if err := users.Create(t.Context(), &domain.User{ID: "user-1", Email: "user@example.com"}); err != nil {
		t.Fatal(err)
	}
	sessions := testutil.NewMockSessionRepo()
	sessions.Users = users
	cfg := DefaultSessionConfig()
	cfg.GraceWindow = grace
	svc := NewSessionService(&testutil.MockTxManager{}, sessions, &testutil.MockTokenGen{Length: 32}, cfg)
	created, err := svc.Create(t.Context(), api.CreateSessionInput{UserID: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := svc.RefreshSession(t.Context(), created.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	return rotatedFixture{svc: svc, sessions: sessions, users: users, old: created.RefreshToken, rotated: rotated}
}

func TestRotatedSessionResolvesLostRaceInsideGraceWindow(t *testing.T) {
	f := newRotatedFixture(t, 5*time.Second)
	// The loser's own refresh attempt reports the race...
	if _, err := f.svc.RefreshSession(t.Context(), f.old); !errors.Is(err, domain.ErrTokenAlreadyRotated) {
		t.Fatalf("lost race = %v, want ErrTokenAlreadyRotated", err)
	}
	// ...and resolves to the session the winner rotated, with its owner.
	session, user, err := f.svc.RotatedSession(t.Context(), f.old)
	if err != nil {
		t.Fatal(err)
	}
	if session.ID != f.rotated.Session.ID || user == nil || user.ID != "user-1" {
		t.Fatalf("resolved session %+v user %+v", session, user)
	}
	// Resolution issues nothing and leaves the winner's tokens current.
	if _, _, err := f.svc.ValidateWithUser(t.Context(), f.rotated.SessionToken); err != nil {
		t.Fatalf("winner's session token stopped working: %v", err)
	}
	if _, err := f.svc.RefreshSession(t.Context(), f.rotated.RefreshToken); err != nil {
		t.Fatalf("winner's refresh token stopped working: %v", err)
	}
}

func TestRotatedSessionRejectsOutsideTheGraceWindow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		grace time.Duration
		token func(rotatedFixture) string
		setup func(*testing.T, rotatedFixture)
		want  error
	}{
		{name: "grace disabled", grace: 0, token: func(f rotatedFixture) string { return f.old }, want: domain.ErrInvalidRefreshToken},
		{name: "unknown token", grace: 5 * time.Second, token: func(rotatedFixture) string { return "unknown-refresh-token-value-000000" }, want: domain.ErrInvalidRefreshToken},
		{name: "current token is not a rotated one", grace: 5 * time.Second, token: func(f rotatedFixture) string { return f.rotated.RefreshToken }, want: domain.ErrInvalidRefreshToken},
		{
			name: "window passed", grace: 5 * time.Second, token: func(f rotatedFixture) string { return f.old },
			setup: func(_ *testing.T, f rotatedFixture) {
				f.svc.now = func() time.Time { return f.rotated.Session.RefreshRotatedAt.Add(5 * time.Second) }
			},
			want: domain.ErrInvalidRefreshToken,
		},
		{
			name: "rotated session idle", grace: 5 * time.Second, token: func(f rotatedFixture) string { return f.old },
			setup: func(_ *testing.T, f rotatedFixture) {
				f.svc.config.IdleTTL = time.Nanosecond
				f.rotated.Session.LastActiveAt = f.rotated.Session.LastActiveAt.Add(-time.Hour)
			},
			want: domain.ErrSessionExpired,
		},
		{
			name: "session revoked since", grace: 5 * time.Second, token: func(f rotatedFixture) string { return f.old },
			setup: func(t *testing.T, f rotatedFixture) {
				if err := f.svc.RevokeByID(t.Context(), f.rotated.Session.ID); err != nil {
					t.Fatal(err)
				}
			},
			want: domain.ErrInvalidRefreshToken,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRotatedFixture(t, tc.grace)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			session, user, err := f.svc.RotatedSession(t.Context(), tc.token(f))
			if !errors.Is(err, tc.want) || session != nil || user != nil {
				t.Fatalf("RotatedSession = %v, %v, %v; want %v", session, user, err, tc.want)
			}
		})
	}
}

func TestRotatedSessionKeepsSessionContextsApart(t *testing.T) {
	f := newRotatedFixture(t, 5*time.Second)
	admin := sessioncontext.With(context.Background(), sessioncontext.Admin)
	if _, _, err := f.svc.RotatedSession(admin, f.old); !errors.Is(err, domain.ErrInvalidRefreshToken) {
		t.Fatalf("app token resolved in the admin context: %v", err)
	}
}
