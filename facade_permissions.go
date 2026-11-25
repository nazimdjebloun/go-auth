package goauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/nazimdjebloun/go-auth/permission"
)

// SyncPermissions reconciles the running binary's catalog in one transaction.
// Explicit calls always reconcile, bypassing the startup fingerprint shortcut.
// It never deletes definitions, changes enabled state, or reapplies existing defaults.
// The context controls the entire operation, including lock waits.
func (a *Auth) SyncPermissions(ctx context.Context) error {
	return a.permissionSync.SyncPermissions(ctx)
}

// SyncPermissions provisions a configured application's catalog without starting
// Auth workers or HTTP. Use a longer context for installations whose initial
// defaults exceed New's bounded startup sync. Explicit calls always reconcile,
// even when the fingerprint matches, repairing missing definition rows. It requires an already migrated
// schema and never initializes administrator identities or runs migrations.
func SyncPermissions(ctx context.Context, in *Config) (err error) {
	cfg, _, err := prepareConfig(in)
	if err != nil {
		return err
	}
	catalog, err := permissioncatalog.FromConfig(cfg.appPermissions.Permissions, cfg.orgPermissions.Permissions)
	if err != nil {
		return err
	}
	if err := requireDriverSupport(&cfg); err != nil {
		return err
	}
	_, db, err := openDatabase(ctx, &cfg)
	if err != nil {
		return err
	}
	if cfg.app.Database.opened {
		defer func() { err = errors.Join(err, db.Close()) }()
	}
	if err := CheckSchema(ctx, db.DB, string(cfg.app.Database.Driver)); err != nil {
		return fmt.Errorf("goauth: permission sync schema compatibility: %w", err)
	}
	return service.NewPermissionSyncService(sqlstore.NewUserRepository(db), sqlstore.NewPermissionCatalogRepository(db), catalog, cfg.logger).SyncPermissions(ctx)
}

// Route setup checks only the frozen declaration identity. Installed definitions
// and current authority remain request-time checks, never setup prerequisites.
func (a *Auth) requireDeclaredPermission(scope permission.Scope, key string) {
	if _, ok := a.permissionCatalog.Lookup(scope, key); !ok {
		panic(fmt.Sprintf("goauth: %s permission %q is not declared in this Auth instance's catalog", scope, key))
	}
}
