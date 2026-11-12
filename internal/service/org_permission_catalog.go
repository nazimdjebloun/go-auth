package service

import (
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

var orgLibraryCatalog = func() []domain.OrgLibraryPermissionDefinition {
	out := []domain.OrgLibraryPermissionDefinition{}
	for _, p := range permissioncatalog.Builtins() {
		if p.Scope == permission.OrgScope {
			out = append(out, domain.OrgLibraryPermissionDefinition{Key: p.Key, Name: p.Name, Description: p.Description})
		}
	}
	return out
}()
