package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/nazimdjebloun/go-auth/domain"
)

func TestPermissionsCatalogNeedsNoDatabase(t *testing.T) {
	command := newPermissionsCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"catalog"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	var catalog []domain.AppLibraryPermissionDefinition
	if err := json.Unmarshal(output.Bytes(), &catalog); err != nil || len(catalog) != 20 {
		t.Fatalf("catalog=%v error=%v", catalog, err)
	}
}
