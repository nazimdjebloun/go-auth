// Package fixturehook lets the goauthtest package reach an Auth's services
// without adding test-only methods to the public goauth API. The goauth
// package registers the lookup when it is initialized.
package fixturehook

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
)

// Fixtures creates test data inside one Auth.
type Fixtures interface {
	CreateUser(ctx context.Context, user service.FixtureUser) (*domain.User, error)
	// SignIn issues a session as a completed sign-in would, second factor
	// included.
	SignIn(ctx context.Context, input api.CreateSessionInput) (*api.SessionResult, error)
}

var lookup func(auth any) (Fixtures, bool)

// Register installs the lookup. Only the goauth package calls it.
func Register(fn func(auth any) (Fixtures, bool)) { lookup = fn }

// For returns the fixtures of auth, a *goauth.Auth.
func For(auth any) (Fixtures, bool) {
	if lookup == nil {
		return nil, false
	}
	return lookup(auth)
}
