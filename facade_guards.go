package goauth

import (
	"fmt"
	"net/http"

	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/middleware"
	"github.com/nazimdjebloun/go-auth/permission"
)

// Guard is an authorization check for an application route, such as Admin()
// or AppPermission(key). Pass guards to Handle, HandleFunc, Protect or Require.
// They always run after authentication, in the order given, so a check never
// runs before the user is known. Guards are built when the route is set up: an
// undeclared permission key panics then, not on the first request.
type Guard interface {
	guard() guardSpec
}

// OrgGuard is a Guard that resolves the request's organization and the
// caller's membership in it. HandleOrg and ProtectOrg require one so the
// handler receives the authorized OrgScope. OrgRole and OrgPermission take the
// organization from the pattern's {orgID} segment (falling back to the org_id
// query parameter); ActiveOrgRole and ActiveOrgPermission take the session's
// active organization, which a path or query value cannot override.
type OrgGuard interface {
	Guard
	orgGuard()
}

type orgSource int

const (
	noOrg orgSource = iota
	pathOrg
	activeOrg
)

type guardSpec struct {
	org   orgSource
	build func(*Auth) func(http.Handler) http.Handler
}

type guardValue guardSpec

func (g guardValue) guard() guardSpec { return guardSpec(g) }

type orgGuardValue struct{ guardValue }

func (orgGuardValue) orgGuard() {}

// Admin requires the admin access of the built-in /admin routes: the admin
// role and the configured second-factor policy, or with app permissions
// enabled, the protected app administrator.
func Admin() Guard {
	return guardValue{build: func(a *Auth) func(http.Handler) http.Handler { return a.adminMW }}
}

// AppPermission requires a live app permission grant. Setting up the route
// panics when app permissions are disabled or the key is not declared.
func AppPermission(key permission.AppPermission) Guard {
	return guardValue{build: func(a *Auth) func(http.Handler) http.Handler {
		if a.services.AppPermissions == nil {
			panicFeatureDisabled(fmt.Sprintf("AppPermission(%q)", key.Key), "app permissions", "WithAppPermissions")
		}
		a.requireDeclaredPermission(permission.AppScope, key.Key)
		return middleware.RequireAppPermission(a.services.AppPermissions, key)
	}}
}

// OrgRole requires membership with at least role in the organization named by
// the pattern's {orgID} segment. Setting up the route panics when
// organizations are disabled.
func OrgRole(role domain.OrgRole) OrgGuard {
	requireValidOrgRole(role)
	return orgGuardValue{guardValue{org: pathOrg, build: func(a *Auth) func(http.Handler) http.Handler {
		if a.services.Org == nil {
			panicFeatureDisabled(fmt.Sprintf("OrgRole(%q)", role), "organizations", "WithOrganizations")
		}
		roleMW := middleware.RequireOrgRole(role)
		return func(next http.Handler) http.Handler { return a.orgMemberMW(roleMW(next)) }
	}}}
}

// ActiveOrgRole is OrgRole for the session's active organization, the one
// selected with POST /auth/orgs/active.
func ActiveOrgRole(role domain.OrgRole) OrgGuard {
	requireValidOrgRole(role)
	return orgGuardValue{guardValue{org: activeOrg, build: func(a *Auth) func(http.Handler) http.Handler {
		if a.services.Org == nil {
			panicFeatureDisabled(fmt.Sprintf("ActiveOrgRole(%q)", role), "organizations", "WithOrganizations")
		}
		return middleware.RequireActiveOrg(role)
	}}}
}

// OrgPermission requires a live organization permission grant in the
// organization named by the pattern's {orgID} segment. Setting up the route
// panics when org permissions are disabled or the key is not declared.
func OrgPermission(key permission.OrgPermission) OrgGuard {
	return orgGuardValue{guardValue{org: pathOrg, build: func(a *Auth) func(http.Handler) http.Handler {
		if a.services.OrgPermissions == nil {
			panicFeatureDisabled(fmt.Sprintf("OrgPermission(%q)", key.Key), "org permissions", "WithOrgPermissions")
		}
		a.requireDeclaredPermission(permission.OrgScope, key.Key)
		return middleware.RequireOrgPermission(a.services.OrgPermissions, key)
	}}}
}

// ActiveOrgPermission is OrgPermission for the session's active organization.
func ActiveOrgPermission(key permission.OrgPermission) OrgGuard {
	return orgGuardValue{guardValue{org: activeOrg, build: func(a *Auth) func(http.Handler) http.Handler {
		if a.services.OrgPermissions == nil {
			panicFeatureDisabled(fmt.Sprintf("ActiveOrgPermission(%q)", key.Key), "org permissions", "WithOrgPermissions")
		}
		a.requireDeclaredPermission(permission.OrgScope, key.Key)
		return middleware.RequireActiveOrgPermission(a.services.OrgPermissions, key)
	}}}
}

func requireValidOrgRole(role domain.OrgRole) {
	if !role.IsValid() {
		panic(fmt.Sprintf(
			"goauth: invalid org role %q — use domain.OrgRoleMember, domain.OrgRoleAdmin, or domain.OrgRoleOwner",
			role,
		))
	}
}

// panicFeatureDisabled stops route setup for a guard whose feature is off: the
// route could only ever answer 503, which is almost always a forgotten option.
func panicFeatureDisabled(guard, feature, option string) {
	panic(fmt.Sprintf("goauth: %s used but %s are disabled; enable %s", guard, feature, option))
}

// guards builds guards into one middleware that runs them in order. Every
// organization guard on a route must take the organization from the same
// place, or the checks could authorize different organizations.
func (a *Auth) guards(guards []Guard) func(http.Handler) http.Handler {
	chain := make([]func(http.Handler) http.Handler, 0, len(guards))
	source := noOrg
	for i, g := range guards {
		if g == nil {
			panic(fmt.Sprintf("goauth: guard %d is nil", i))
		}
		spec := g.guard()
		if spec.org != noOrg {
			if source != noOrg && source != spec.org {
				panic("goauth: a route's guards mix the {orgID} organization (OrgRole, OrgPermission) with the session's active organization (ActiveOrgRole, ActiveOrgPermission); use one source")
			}
			source = spec.org
		}
		chain = append(chain, spec.build(a))
	}
	return func(next http.Handler) http.Handler {
		for i := len(chain) - 1; i >= 0; i-- {
			next = chain[i](next)
		}
		return next
	}
}

// Require returns middleware that authenticates the request, then runs guards,
// for routers that attach middleware to routes or groups, such as chi's
// r.With(auth.Require(goauth.Admin())). It adds no CORS, CSRF or rate
// limiting; Protect builds the complete chain. Service-only instances return
// middleware that answers 503 http_disabled.
func (a *Auth) Require(guards ...Guard) func(http.Handler) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTPMiddleware
	}
	chain := a.guards(guards)
	return func(next http.Handler) http.Handler {
		if next == nil {
			panic("goauth: Require middleware requires a handler")
		}
		return a.RequireAuth(chain(next))
	}
}

// HandleOrg is Handle for a handler that receives the authorized
// organization. org decides where the organization comes from: OrgRole or
// OrgPermission read the pattern's {orgID}, ActiveOrgRole or
// ActiveOrgPermission the session's active organization.
//
//	auth.HandleOrg(mux, "GET /orgs/{orgID}/invoices", listInvoices, goauth.OrgPermission(ReadInvoices))
func (a *Auth) HandleOrg(mux *http.ServeMux, pattern string, next OrgHandlerFunc, org OrgGuard, guards ...Guard) {
	if mux == nil {
		panic("goauth: HandleOrg requires a ServeMux")
	}
	h := a.ProtectOrg(pattern, next, org, guards...)
	mux.Handle(pattern, h)
	a.registerPreflight(mux, pattern, h)
}

// ProtectOrg is Protect for a handler that receives the authorized
// organization, for routers other than ServeMux. See HandleOrg.
func (a *Auth) ProtectOrg(pattern string, next OrgHandlerFunc, org OrgGuard, guards ...Guard) http.Handler {
	if !a.cfg.browserEnabled() {
		return a.denyHTTP()
	}
	if org == nil {
		panic("goauth: ProtectOrg requires an organization guard such as OrgPermission or ActiveOrgRole")
	}
	return a.Protect(pattern, a.orgScopeHandler(next), append([]Guard{org}, guards...)...)
}
