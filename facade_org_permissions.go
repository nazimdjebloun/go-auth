package goauth

import (
	"context"
	"net/http"

	"github.com/nazimdjebloun/go-auth/permission"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
)

// InitializeOrgPermissions enables authorization for an existing org as its owner.
func (a *Auth) InitializeOrgPermissions(ctx context.Context, input api.InitializeOrgPermissionsInput) error {
	if a.services.OrgPermissions == nil {
		return domain.ErrOrgPermissionsDisabled
	}
	return a.services.OrgPermissions.Initialize(ctx, input)
}

// RequireOrgPermission checks live org access after RequireAuth.
// With org permissions enabled in browser mode, an undeclared key panics when
// this factory is called. Setup checks only scope/key in the instance's catalog;
// tenant initialization, installed/enabled state and grants remain live checks.
func (a *Auth) RequireOrgPermission(key permission.OrgPermission) func(http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTPMiddleware
	}
	if a.services.OrgPermissions != nil {
		a.requireDeclaredPermission(permission.OrgScope, key.Key)
	}
	return middleware.RequireOrgPermission(a.services.OrgPermissions, key)
}

// RequireActiveOrgPermission uses the session's org ID and checks live grants.
// It applies RequireOrgPermission's setup-time declaration check.
func (a *Auth) RequireActiveOrgPermission(key permission.OrgPermission) func(http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTPMiddleware
	}
	if a.services.OrgPermissions != nil {
		a.requireDeclaredPermission(permission.OrgScope, key.Key)
	}
	return middleware.RequireActiveOrgPermission(a.services.OrgPermissions, key)
}

// RequireOrgPermissionScope passes the authorized tenant scope to an application handler.
// It includes authentication; prefer ProtectOrgScope for browser HTTP routes.
// It applies RequireOrgPermission's setup-time declaration check.
func (a *Auth) RequireOrgPermissionScope(key permission.OrgPermission, next OrgHandlerFunc) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.RequireAuth(a.RequireOrgPermission(key)(a.orgScopeHandler(next)))
}

// RequireActiveOrgPermissionScope checks live grants before exposing the active scope.
// It includes authentication; prefer ProtectActiveOrgScope for browser HTTP routes.
// It applies RequireOrgPermission's setup-time declaration check.
func (a *Auth) RequireActiveOrgPermissionScope(key permission.OrgPermission, next OrgHandlerFunc) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	return a.RequireAuth(a.RequireActiveOrgPermission(key)(a.orgScopeHandler(next)))
}
