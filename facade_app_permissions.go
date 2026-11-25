package goauth

import (
	"context"
	"net/http"

	"github.com/nazimdjebloun/go-auth/permission"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// InitializeAppPermissions is trusted first-install setup with no HTTP route.
// It creates protected roles and the initial assignment, not permission records.
func (a *Auth) InitializeAppPermissions(ctx context.Context, input api.InitializeAppPermissionsInput) error {
	if a.services.AppPermissions == nil {
		return domain.ErrAppPermissionsDisabled
	}
	return a.services.AppPermissions.Initialize(ctx, input)
}

// RequireAppPermission checks current SQL access after RequireAuth middleware.
// With app permissions enabled in browser mode, an undeclared key panics when
// this factory is called. Setup checks only scope/key in the instance's catalog;
// installed/enabled state and grants are checked on every request.
func (a *Auth) RequireAppPermission(key permission.AppPermission) func(http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTPMiddleware
	}
	if a.services.AppPermissions != nil {
		a.requireDeclaredPermission(permission.AppScope, key.Key)
	}
	return middleware.RequireAppPermission(a.services.AppPermissions, key)
}
