package service

import (
	"context"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/permission"
)

// ListPermissions queries installed records for authorized role editors.
func (s *OrgPermissionsService) ListPermissions(ctx context.Context, input api.ListOrgPermissionsInput) ([]domain.OrgPermission, error) {
	if err := s.require(ctx, input.Actor, "goauth.org.permissions.read"); err != nil {
		return nil, err
	}
	limit, err := orgPage(input.Limit, input.Offset)
	if err != nil {
		return nil, err
	}
	rows, err := s.permissions.ListOrgPermissions(ctx, input.Actor.OrgID, limit, input.Offset)
	for i := range rows {
		_, rows[i].IsDeclared = s.config.Catalog.Lookup(permission.OrgScope, rows[i].Key)
	}
	return rows, err
}
