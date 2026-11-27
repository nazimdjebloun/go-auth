package goauth

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// InitializeOrgPermissions enables authorization for an existing org as its owner.
func (a *Auth) InitializeOrgPermissions(ctx context.Context, input api.InitializeOrgPermissionsInput) error {
	if a.services.OrgPermissions == nil {
		return domain.ErrOrgPermissionsDisabled
	}
	return a.services.OrgPermissions.Initialize(ctx, input)
}
