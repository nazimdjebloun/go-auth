package openapi

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/internal/httproutes"
)

var update = flag.Bool("update", false, "rewrite openapi/openapi.json")

// published is the committed reference document, at the repository root.
const published = "../../openapi/openapi.json"

var allFeatures = httproutes.AllFeatures()

func testOptions(features httproutes.Features) Options {
	return Options{
		Version: "v0.0.0-test", Features: features,
		SessionCookie: "goauth_session", AdminSessionCookie: "goauth_admin_session",
		CSRFHeader: "X-CSRF-Token", SessionContextHeader: "X-GoAuth-Session",
		ErrorCodes: []string{"unauthorized", "invalid_input"},
	}
}

// The published document is the reference, so each change to a route's wire
// shows up as a reviewed diff of openapi/openapi.json.
func TestReferenceIsPublished(t *testing.T) {
	got, err := Reference("")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(published, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(published)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/openapi -update)", err)
	}
	if !bytes.Equal(got, bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))) {
		t.Fatal("openapi/openapi.json is out of date; run go test ./internal/openapi -update and review the diff")
	}
}

// The document lists exactly the routes the features mount.
func TestDocumentListsTheMountedRoutes(t *testing.T) {
	for name, features := range map[string]httproutes.Features{
		"all":     allFeatures,
		"minimal": {},
		"orgs":    {Organizations: true},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := Document(testOptions(features))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Paths map[string]map[string]json.RawMessage `json:"paths"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for path, item := range doc.Paths {
				for method := range item {
					got[strings.ToUpper(method)+" "+path] = true
				}
			}
			want := httproutes.Routes(features)
			if len(got) != len(want) {
				t.Errorf("document has %d operations, the features mount %d", len(got), len(want))
			}
			for _, route := range want {
				if !got[route.Pattern] {
					t.Errorf("%s is mounted but not documented", route.Pattern)
				}
			}
		})
	}
}

func TestDocumentIsDeterministic(t *testing.T) {
	first, err := Document(testOptions(allFeatures))
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		again, err := Document(testOptions(allFeatures))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Fatal("two builds of one configuration differ")
		}
	}
}
