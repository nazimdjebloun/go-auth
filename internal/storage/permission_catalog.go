package storage

import (
	"context"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"

	"github.com/nazimdjebloun/go-auth/permission"
)

// PermissionCatalogStore participates in the caller's users-first transaction.
type PermissionCatalogStore interface {
	CatalogFingerprint(context.Context) (string, error)
	SetCatalogFingerprint(context.Context, string) error
	PermissionCatalogStatus(context.Context) ([]PermissionCatalogStatus, error)
	LockPermissionCatalog(context.Context) error
	UpsertPermission(context.Context, permissioncatalog.Definition) (id string, inserted bool, err error)
	InsertPermissionDefaults(context.Context, permissioncatalog.Definition, string) error
}

// PermissionCatalogStatus exposes operational state and insertion-time receipts.
type PermissionCatalogStatus struct {
	Scope           permission.Scope
	Key             string
	IsEnabled       bool
	InitialDefaults []permissioncatalog.Role
}

// PermissionDefaults applies current code defaults only during built-in role creation.
type PermissionDefaults interface {
	ApplyPermissionDefaults(context.Context, permission.Scope, string, string, []string) error
}
