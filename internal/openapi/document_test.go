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

var update = flag.Bool("update", false, "rewrite testdata/openapi.json")

const golden = "testdata/openapi.json"

var allFeatures = httproutes.Features{
	EmailChange: true, OrgPermissions: true, OrgPermissionManagement: true,
	AppPermissions: true, AppPermissionManagement: true, EmailRegistration: true,
	Invite: true, OAuth: true, Organizations: true,
}

func testOptions(features httproutes.Features) Options {
	return Options{
		Version: "v0.0.0-test", Features: features,
		SessionCookie: "goauth_session", AdminSessionCookie: "goauth_admin_session",
		CSRFHeader: "X-CSRF-Token", SessionContextHeader: "X-GoAuth-Session",
		ErrorCodes: []string{"unauthorized", "invalid_input"},
	}
}

// The document of every route is pinned, so each change to a route's wire
// shows up as a reviewed diff.
func TestDocumentMatchesGolden(t *testing.T) {
	got, err := Document(testOptions(allFeatures))
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/openapi -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the document differs from testdata/openapi.json; run go test ./internal/openapi -update and review the diff")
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
