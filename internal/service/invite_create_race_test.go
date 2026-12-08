package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/internal/testutil"
)

// barrierTokenGen holds each caller until n callers are waiting. CreateInvite
// generates the code after its unlocked checks and before the insert, so the
// barrier lines every racer up inside that window.
type barrierTokenGen struct {
	testutil.MockTokenGen
	mu      sync.Mutex
	waiting int
	n       int
	release chan struct{}
}

func (g *barrierTokenGen) Generate() (string, error) {
	g.mu.Lock()
	g.waiting++
	if g.waiting == g.n {
		close(g.release)
	}
	g.mu.Unlock()
	select {
	case <-g.release:
	case <-time.After(10 * time.Second):
	}
	return g.MockTokenGen.Generate()
}

func TestCreateInvite_ConcurrentSameEmailCreatesOne(t *testing.T) {
	const racers = 4
	f := newPasswordTransactionFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	const adminID = "00000000-0000-4000-8000-000000000091"
	if err := f.users.Create(ctx, &domain.User{
		ID: adminID, Email: "invite-race-admin@example.com", Name: "Admin",
		Role: domain.RoleAdmin, IsVerified: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	gen := &barrierTokenGen{MockTokenGen: testutil.MockTokenGen{Length: 32}, n: racers, release: make(chan struct{})}
	invites := sqlstore.NewInviteRepository(f.db)
	sessSvc := NewSessionService(f.db, f.sessions, gen, DefaultSessionConfig())
	svc := NewInviteService(f.users, f.sessions, invites, f.hasher, gen, &testutil.MockMailer{}, f.db, defaultTestConfig(), sessSvc, nil)

	errs := make(chan error, racers)
	var wg sync.WaitGroup
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.CreateInvite(ctx, api.CreateInviteInput{Email: "race-invitee@example.com", AdminID: adminID})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	created, exists := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			created++
		case authErrCode(err) == domain.ErrInviteExists.Code:
			exists++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if created != 1 || exists != racers-1 {
		t.Fatalf("created=%d invite_exists=%d, want 1 and %d", created, exists, racers-1)
	}
	var pending int
	if err := f.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM invites WHERE email=$1 AND status='pending'", "race-invitee@example.com").Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("pending invites for the address = %d, want 1", pending)
	}
}
