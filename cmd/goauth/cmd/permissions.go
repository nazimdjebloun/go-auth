package cmd

import (
	"encoding/json"

	"github.com/nazimdjebloun/go-auth/internal/service"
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
