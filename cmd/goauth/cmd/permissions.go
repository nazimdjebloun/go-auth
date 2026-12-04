package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/nazimdjebloun/go-auth/audit"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/internal/service"
	"github.com/nazimdjebloun/go-auth/internal/sqlstore"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newPermissionsCommand()) }

func newPermissionsCommand() *cobra.Command {
	group := &cobra.Command{Use: "permissions", Short: "Inspect go-auth's built-in permissions"}
	group.AddCommand(&cobra.Command{Use: "catalog", Short: "Print go-auth's built-in permissions as JSON, without your application's", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(service.AppLibraryPermissionCatalog())
	}})

	return group
}

// seedAppAdministrator creates user as an app administrator, through the same
// service code as Auth.Trusted().Auth.SeedAdmin, and records the creation in the
// same transaction. No dispatcher is started: this command configures no
// external delivery sinks, so the audit record is database-only.
func seedAppAdministrator(ctx context.Context, user *domain.User, force bool, db *sqlstore.DB) error {
	users := sqlstore.NewUserRepository(db).WithAppPermissions()
	repo := sqlstore.NewAppPermissionsRepository(db)
	publisher := audit.NewService(audit.ServiceConfig{EnqueueFailureMode: func(audit.Event) audit.FailureMode { return audit.FailureClosed }}, db, sqlstore.NewRecordRepository(db), nil, slog.Default())
	s := service.NewAppPermissionsService(db, users, nil, nil, repo, repo, repo, repo, service.AppPermissionsServiceConfig{Audit: publisher})
	err := users.WithAdminGuard(ctx, func(ctx context.Context) error {
		if err := s.SeedAdministrator(ctx, user, force); err != nil {
			return err
		}
		e := audit.NewEvent(audit.EventAdminUserCreated, audit.WithActor(user.ID))
		e.Success = true
		e.Metadata = map[string]any{"source": "cli", "roleId": *user.AppRoleID}
		return publisher.Record(ctx, e)
	})
	if errors.Is(err, domain.ErrAdminExists) {
		return errors.New("seed-admin: app authorization is already initialized; pass --force to create another protected administrator")
	}
	return err
}
