package goauth

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
)

// Register creates a new email/password account. input.IP and
// input.UserAgent, when set, are recorded on the resulting session and any
// audit event this produces — pass the caller's real values for a
// programmatic (non-HTTP) integration; the built-in HTTP handler already
// does this for you.
func (a *Auth) Register(ctx context.Context, input api.RegisterInput) (*api.RegisterResult, error) {
	return a.services.Auth.Register(ctx, input)
}

// Login authenticates an email/password account. input.IP and
// input.UserAgent, when set, are recorded on the resulting session and any
// audit event this produces.
func (a *Auth) Login(ctx context.Context, input api.LoginInput) (*api.LoginResult, error) {
	return a.services.Auth.Login(ctx, input)
}


