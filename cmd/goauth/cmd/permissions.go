package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newPermissionsCommand()) }

func newPermissionsCommand() *cobra.Command {
	group := &cobra.Command{Use: "permissions", Short: "Manage optional library permission definitions"}
	group.AddCommand(&cobra.Command{Use: "catalog", Short: "Print the fixed library catalog without connecting to a database", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(service.AppLibraryPermissionCatalog())
	}})

	return group
}

// CLI writes use the same transaction writer with database-only durable audit.
// No dispatcher is started: this command configures no external delivery sinks.
func cliAppPermissions(db *sqlstore.DB) (*service.AppPermissionsService, *sqlstore.UserRepository, *sqlstore.AppPermissionsRepository) {
	users := sqlstore.NewUserRepository(db).WithAppPermissions()
	repo := sqlstore.NewAppPermissionsRepository(db)
	publisher := audit.NewService(audit.ServiceConfig{EnqueueFailureMode: func(audit.Event) audit.FailureMode { return audit.FailureClosed }}, db, sqlstore.NewRecordRepository(db), nil, slog.Default())
	s := service.NewAppPermissionsService(db, users, nil, nil, repo, repo, repo, repo, service.AppPermissionsServiceConfig{Audit: publisher})
	return s, users, repo
}

func seedAppAdministrator(ctx context.Context, user *domain.User, force bool, db *sqlstore.DB) error {
	s, users, repo := cliAppPermissions(db)
	return users.WithAdminGuard(ctx, func(ctx context.Context) error {
		revision, err := repo.AppStateRevision(ctx)
		if err != nil {
			return err
		}
		if revision == 0 {
			if err := users.Create(ctx, user); err != nil {
				return err
			}
			if err := s.Initialize(ctx, api.InitializeAppPermissionsInput{AdministratorUserID: user.ID}); err != nil {
				return err
			}
			stored, err := users.GetByIDForUpdate(ctx, user.ID)
			if err != nil {
				return err
			}
			*user = *stored
			return nil
		}
		if !force {
			return fmt.Errorf("app authorization is already initialized; pass --force to create another protected administrator")
		}
		if err := repo.LockAppState(ctx); err != nil {
			return err
		}
		role, err := repo.RoleBySlug(ctx, "admin")
		if err != nil {
			return err
		}
		if role == nil || !role.IsAdmin() {
			return domain.ErrAppRoleNotFound
		}
		now := time.Now().UTC()
		user.AppRoleID = &role.ID
		if err := users.Create(ctx, user); err != nil {
			return err
		}
		changed, err := repo.SetUserAppRole(ctx, user.ID, role.ID, user.AppRoleAssignmentRevision, now)
		if err != nil {
			return err
		}
		if !changed {
			return domain.ErrAppAuthorizationConflict
		}
		user.AppRoleAssignmentRevision++
		if err := repo.BumpAppState(ctx); err != nil {
			return err
		}
		e := audit.NewEvent(audit.EventAdminUserCreated, audit.WithActor(user.ID))
		e.Success = true
		e.Metadata = map[string]any{"source": "cli", "roleId": *user.AppRoleID, "createdAt": time.Now().UTC()}
		publisher := audit.NewService(audit.ServiceConfig{EnqueueFailureMode: func(audit.Event) audit.FailureMode { return audit.FailureClosed }}, db, sqlstore.NewRecordRepository(db), nil, slog.Default())
		return publisher.Record(ctx, e)
	})
}
