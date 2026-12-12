package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/openapi"
)

func TestOpenAPIPrintsTheReferenceDocument(t *testing.T) {
	want, err := openapi.Reference("https://api.example.com")
	if err != nil {
		t.Fatal(err)
	}

	command := newOpenAPICommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs([]string{"--server-url", "https://api.example.com"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), want) {
		t.Error("standard output differs from openapi.Reference")
	}

	file := filepath.Join(t.TempDir(), "openapi.json")
	command = newOpenAPICommand()
	command.SetArgs([]string{"--server-url", "https://api.example.com", "-o", file})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(file) //nolint:gosec // G304: a file under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, want) {
		t.Error("the written file differs from openapi.Reference")
	}
}
