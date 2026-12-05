package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

func TestNormalizeOrgSlug(t *testing.T) {
	for in, want := range map[string]string{
		"acme":                  "acme",
		" Acme-Corp ":           "acme-corp",
		"a":                     "a",
		"9lives":                "9lives",
		strings.Repeat("a", 63): strings.Repeat("a", 63),
	} {
		got, err := normalizeOrgSlug(in)
		if err != nil || got != want {
			t.Errorf("normalizeOrgSlug(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "-acme", "acme-", "ac me", "acme_corp", "acme.corp", "acme/../x",
		"<b>acme</b>", "äcme", strings.Repeat("a", 64),
	} {
		if got, err := normalizeOrgSlug(in); !errors.Is(err, domain.ErrInvalidSlug) {
			t.Errorf("normalizeOrgSlug(%q) = %q, %v; want ErrInvalidSlug", in, got, err)
		}
	}
	if _, err := normalizeOrgSlug(" ADMIN "); !errors.Is(err, domain.ErrOrgSlugReserved) {
		t.Errorf("reserved slug in another case = %v, want ErrOrgSlugReserved", err)
	}
}

func TestNormalizeOrgName(t *testing.T) {
	for in, want := range map[string]string{
		"Acme":                   "Acme",
		"  Acme Corp  ":          "Acme Corp",
		"Société Générale":       "Société Générale",
		"株式会社":                   "株式会社",
		strings.Repeat("é", 100): strings.Repeat("é", 100),
	} {
		got, err := normalizeOrgName(in)
		if err != nil || got != want {
			t.Errorf("normalizeOrgName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "   ", strings.Repeat("a", 101), "Acme\r\nBcc: x@y.com", "Acme\x00",
		"Acme\u202eevil", "Ac\u200bme", "\xffAcme",
	} {
		if got, err := normalizeOrgName(in); !errors.Is(err, domain.ErrInvalidName) {
			t.Errorf("normalizeOrgName(%q) = %q, %v; want ErrInvalidName", in, got, err)
		}
	}
}

func TestUpdateOrgValidatesChangedNameAndSlug(t *testing.T) {
	orgSvc, _ := newTestOrgInviteService()
	ctx := context.Background()
	org, err := orgSvc.CreateOrg(ctx, api.CreateOrgInput{Name: " Acme ", Slug: "Acme", OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if org.Name != "Acme" || org.Slug != "acme" {
		t.Fatalf("created %q / %q, want Acme / acme", org.Name, org.Slug)
	}

	update := func(name, slug *string) error {
		_, err := orgSvc.UpdateOrg(ctx, api.UpdateOrgInput{OrgID: org.ID, ActorID: "owner-1", Name: name, Slug: slug})
		return err
	}
	empty, long, bad := "", strings.Repeat("a", 300), "not a slug"
	if err := update(&empty, nil); !errors.Is(err, domain.ErrInvalidName) {
		t.Errorf("update to empty name = %v, want ErrInvalidName", err)
	}
	if err := update(nil, &long); !errors.Is(err, domain.ErrInvalidSlug) {
		t.Errorf("update to 300-byte slug = %v, want ErrInvalidSlug", err)
	}
	if err := update(nil, &bad); !errors.Is(err, domain.ErrInvalidSlug) {
		t.Errorf("update to %q = %v, want ErrInvalidSlug", bad, err)
	}
	reserved := "Admin"
	if err := update(nil, &reserved); !errors.Is(err, domain.ErrOrgSlugReserved) {
		t.Errorf("update to %q = %v, want ErrOrgSlugReserved", reserved, err)
	}

	name, slug := "Acme Two", "Acme-Two"
	if err := update(&name, &slug); err != nil {
		t.Fatalf("valid update: %v", err)
	}
	got, err := orgSvc.orgs.GetByID(ctx, org.ID)
	if err != nil || got == nil || got.Name != "Acme Two" || got.Slug != "acme-two" {
		t.Fatalf("after update: %+v, %v", got, err)
	}
}

// Orgs created before the rules keep working: a client that sends every field
// back unchanged must not be refused for a value it did not change.
func TestUpdateOrgDoesNotRevalidateUnchangedValues(t *testing.T) {
	orgSvc, _ := newTestOrgInviteService()
	ctx := context.Background()
	org, err := orgSvc.CreateOrg(ctx, api.CreateOrgInput{Name: "Acme", Slug: "acme", OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	legacy := *org
	legacy.Name, legacy.Slug = strings.Repeat("n", 150), "Legacy_Slug"
	if err := orgSvc.orgs.Update(ctx, &legacy); err != nil {
		t.Fatal(err)
	}

	name, slug := legacy.Name, legacy.Slug
	if _, err := orgSvc.UpdateOrg(ctx, api.UpdateOrgInput{OrgID: org.ID, ActorID: "owner-1", Name: &name, Slug: &slug}); err != nil {
		t.Fatalf("update with unchanged legacy values: %v", err)
	}
}
