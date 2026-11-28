package service

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/nazimdjebloun/go-auth/internal/permissioncatalog"
	"github.com/nazimdjebloun/go-auth/internal/storage"
)

// PermissionSyncService shares reconciliation between explicit repair and startup.
// Startup alone may skip mutations when the persisted fingerprint matches.
type PermissionSyncService struct {
	users   storage.AdminGuardStore
	store   storage.PermissionCatalogStore
	catalog *permissioncatalog.Catalog
	logger  *slog.Logger
}

// NewPermissionSyncService builds the service that synchronizes catalog
// definitions into SQL. logger is optional; slog.Default is used otherwise.
func NewPermissionSyncService(users storage.AdminGuardStore, store storage.PermissionCatalogStore, catalog *permissioncatalog.Catalog, logger ...*slog.Logger) *PermissionSyncService {
	log := slog.Default()
	if len(logger) > 0 && logger[0] != nil {
		log = logger[0]
	}
	return &PermissionSyncService{users: users, store: store, catalog: catalog, logger: log}
}

// SyncPermissions always reconciles, including rows manually deleted after sync.
// Existing definitions never receive insertion defaults again.
func (s *PermissionSyncService) SyncPermissions(ctx context.Context) error {
	return s.synchronize(ctx, true)
}

// SyncPermissionsOnStartup avoids mutation locks/writes for an unchanged catalog.
func (s *PermissionSyncService) SyncPermissionsOnStartup(ctx context.Context) error {
	return s.synchronize(ctx, false)
}

func (s *PermissionSyncService) synchronize(ctx context.Context, reconcile bool) error {
	fingerprint := s.catalog.Fingerprint()
	installed, err := s.store.CatalogFingerprint(ctx)
	if err != nil {
		return fmt.Errorf("reading permission catalog fingerprint: %w", err)
	}
	var states []storage.PermissionCatalogStatus
	if reconcile || installed != fingerprint {
		err = s.users.WithAdminGuard(ctx, func(ctx context.Context) error {
			if err := s.store.LockPermissionCatalog(ctx); err != nil {
				return fmt.Errorf("locking permission catalog: %w", err)
			}
			installed, err := s.store.CatalogFingerprint(ctx)
			if err != nil {
				return err
			}
			if !reconcile && installed == fingerprint {
				states, err = s.store.PermissionCatalogStatus(ctx)
				return err
			}
			for _, p := range s.catalog.Entries() {
				id, inserted, err := s.store.UpsertPermission(ctx, p)
				if err != nil {
					return fmt.Errorf("syncing %s permission %q: %w", p.Scope, p.Key, err)
				}
				if inserted {
					if err := s.store.InsertPermissionDefaults(ctx, p, id); err != nil {
						return fmt.Errorf("applying initial defaults for %q: %w", p.Key, err)
					}
				}
			}
			if err := s.store.SetCatalogFingerprint(ctx, fingerprint); err != nil {
				return err
			}
			states, err = s.store.PermissionCatalogStatus(ctx)
			return err
		})
		if err != nil {
			return err
		}
	} else {
		states, err = s.store.PermissionCatalogStatus(ctx)
		if err != nil {
			return fmt.Errorf("reading permission catalog diagnostics: %w", err)
		}
	}
	// Operational enabled state is intentionally outside the code fingerprint.
	// Read it on every boot, including the no-lock/no-write fast path.
	seen := map[string]bool{}
	disabled := []string{}
	lateDefaults := []string{}
	for _, state := range states {
		p, declared := s.catalog.Lookup(state.Scope, state.Key)
		if !declared {
			continue
		}
		identity := string(state.Scope) + ":" + state.Key
		seen[identity] = true
		if !state.IsEnabled {
			disabled = append(disabled, identity)
		}
		for _, role := range p.DefaultRoles {
			if !slices.Contains(state.InitialDefaults, role) {
				lateDefaults = append(lateDefaults, identity+" -> "+string(role))
			}
		}
	}
	missing := []string{}
	for _, p := range s.catalog.Entries() {
		identity := string(p.Scope) + ":" + p.Key
		if !seen[identity] {
			missing = append(missing, identity)
		}
	}
	if len(missing) > 0 {
		s.logger.Warn("declared permission definitions are missing; startup does not repair manual deletion; run goauth.SyncPermissions(ctx, cfg); checks deny access", "permissions", missing)
	}
	if len(disabled) > 0 {
		s.logger.Warn("declared permissions are installed but disabled; checks will deny access", "permissions", disabled)
	}
	if len(lateDefaults) > 0 {
		s.logger.Warn("DefaultFor applies to new roles only; existing role grants are unchanged because these defaults were added after permission insertion", "defaults", lateDefaults)
	}
	return nil
}
