package service

import (
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/permission"
)

var appLibraryCatalog = func() []domain.AppLibraryPermissionDefinition {
	out := []domain.AppLibraryPermissionDefinition{}
	for _, p := range permissioncatalog.Builtins() {
		if p.Scope == permission.ScopeApp {
			out = append(out, domain.AppLibraryPermissionDefinition{Key: p.Key, Name: p.Name, Description: p.Description})
		}
	}
	return out
}()

// AppLibraryPermissionCatalog returns a copy of the library's built-in app
// permission definitions.
func AppLibraryPermissionCatalog() []domain.AppLibraryPermissionDefinition {
	return append([]domain.AppLibraryPermissionDefinition(nil), appLibraryCatalog...)
}
