package goauth

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/fixturehook"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

func init() {
	fixturehook.Register(func(auth any) (fixturehook.Fixtures, bool) {
		a, ok := auth.(*Auth)
		if !ok || a == nil || a.services.Auth == nil || a.services.Session == nil {
			return nil, false
		}
		return authFixtures{a.services.Auth, a.services.Session}, true
	})
}

// authFixtures serves the goauthtest package.
type authFixtures struct {
	auth     *service.AuthService
	sessions *service.SessionService
}

func (f authFixtures) CreateUser(ctx context.Context, user service.FixtureUser) (*domain.User, error) {
	return f.auth.CreateFixtureUser(ctx, user)
}

func (f authFixtures) SignIn(ctx context.Context, input api.CreateSessionInput) (*api.SessionResult, error) {
	return f.sessions.CreateFixtureSession(ctx, input)
}
