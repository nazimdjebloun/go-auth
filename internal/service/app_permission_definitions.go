package service

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/permission"
)

// ListPermissions queries installed records for authorized role editors.
func (s *AppPermissionsService) ListPermissions(ctx context.Context, input api.ListAppPermissionsInput) ([]domain.AppPermission, error) {
	if err := s.require(ctx, input.Actor, "goauth.app.permissions.read"); err != nil {
		return nil, err
	}
	limit, err := appPage(input.Limit, input.Offset)
	if err != nil {
		return nil, err
	}
	rows, err := s.permissions.ListAppPermissions(ctx, limit, input.Offset)
	for i := range rows {
		_, rows[i].IsDeclared = s.config.Catalog.Lookup(permission.AppScope, rows[i].Key)
	}
	return rows, err
}
