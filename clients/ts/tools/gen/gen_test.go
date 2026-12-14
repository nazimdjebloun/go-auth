package main

import (
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/golden")

// TestGolden runs the generator on a small document and Go checkout
// (testdata) and compares every output file with testdata/golden. Run with
// -update after an intended change and review the diff.
func TestGolden(t *testing.T) {
	files, warnings := generate(
		filepath.Join("testdata", "openapi.json"),
		filepath.Join("testdata", "src"),
		filepath.Join("testdata", "docs.md"),
	)
	files["warnings.txt"] = strings.Join(append(warnings, ""), "\n")

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		golden := filepath.Join("testdata", "golden", strings.ReplaceAll(filepath.ToSlash(name), "/", "__"))
		if *update {
			//nolint:gosec // G301: golden files in the repository
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			//nolint:gosec // G306: golden files in the repository
			if err := os.WriteFile(golden, []byte(files[name]), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden) //nolint:gosec // G304: a file under testdata
		if err != nil {
			t.Fatalf("%s: %v (run go test -update)", name, err)
		}
		if string(want) != files[name] {
			t.Errorf("%s differs from %s; run go test -update and review the diff\n--- got ---\n%s", name, golden, files[name])
		}
	}
}

func TestInputKey(t *testing.T) {
	for in, want := range map[string]string{"orgID": "orgId", "provider": "provider", "requestID": "requestId", "ID": "Id"} {
		if got := inputKey(in); got != want {
			t.Errorf("inputKey(%q) = %q, want %q", in, got, want)
		}
	}
}
