package cmd

import (
	"os"

	"github.com/nazimdjebloun/go-auth/internal/openapi"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newOpenAPICommand()) }

func newOpenAPICommand() *cobra.Command {
	var serverURL, output string
	cmd := &cobra.Command{
		Use:   "openapi",
		Short: "Print the OpenAPI 3.1 document of every built-in route",
		Long: `Print the OpenAPI 3.1 document of every built-in route, with every optional
feature on and the default cookie names. Operations behind a feature carry
x-goauth-feature. For the document of your own configuration, call
Config.OpenAPI or Auth.OpenAPI.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			doc, err := openapi.Reference(serverURL)
			if err != nil {
				return err
			}
			if output == "" || output == "-" {
				_, err = cmd.OutOrStdout().Write(doc)
				return err
			}
			// The document describes public routes; it is not a secret.
			return os.WriteFile(output, doc, 0o644) //nolint:gosec // G306: a public document
		},
	}
	cmd.Flags().StringVar(&serverURL, "server-url", "", "the API's public URL, listed under servers")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the document to this file instead of standard output")
	return cmd
}
