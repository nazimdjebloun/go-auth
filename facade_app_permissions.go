package goauth

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// InitializeAppPermissions is trusted first-install setup with no HTTP route.
// It creates protected roles and the initial assignment, not permission records.
func (a *Auth) InitializeAppPermissions(ctx context.Context, input api.InitializeAppPermissionsInput) error {
	if a.services.AppPermissions == nil {
		return domain.ErrAppPermissionsDisabled
	}
	return a.services.AppPermissions.Initialize(ctx, input)
}
