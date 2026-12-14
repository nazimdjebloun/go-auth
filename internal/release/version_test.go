package release

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVersionMatchesReleaseMetadata(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql", "sqlite"} {
		data, err := os.ReadFile(filepath.Clean(filepath.Join("..", "migrations", dialect, "catalog.json")))
		if err != nil {
			t.Fatal(err)
		}
		var catalog struct {
			Release string `json:"release"`
		}
		if err := json.Unmarshal(data, &catalog); err != nil {
			t.Fatal(err)
		}
		if catalog.Release != Version {
			t.Fatalf("update library Version with %s release metadata", dialect)
		}
	}
	data, err := os.ReadFile("../../website/content/docs/(go-auth)/changelog/meta.json")
	if err != nil {
		t.Fatal(err)
	}
	var changelog struct {
		Pages []string `json:"pages"`
	}
	if err := json.Unmarshal(data, &changelog); err != nil {
		t.Fatal(err)
	}
	if len(changelog.Pages) < 2 || changelog.Pages[1] != Version {
		t.Fatal("update library Version with latest changelog")
	}
}
