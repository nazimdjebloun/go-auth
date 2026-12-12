package handler

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
	"github.com/nazimdjebloun/go-auth/httpapi"
)

type queryFixture struct {
	httpapi.Page
	Search   *string           `query:"search"`
	Verified *bool             `query:"verified"`
	Before   *time.Time        `query:"before"`
	Types    []string          `query:"types"`
	OrderBy  api.UserSortField `query:"orderBy"`
	Role     *domain.Role      `query:"role"`
	Ignored  string
}

func TestDecodeQueryReadsEveryKind(t *testing.T) {
	r := httptest.NewRequest("GET", "/x?offset=20&limit=5&search=ana&verified=false&before=2026-01-02T03:04:05Z&types=a,b&orderBy=updated_at&role=admin&Ignored=x&unknown=y", nil)
	var q queryFixture
	if err := decodeQuery(r, &q); err != nil {
		t.Fatal(err)
	}
	if q.Offset != 20 || q.Limit == nil || *q.Limit != 5 {
		t.Errorf("page = %d %v", q.Offset, q.Limit)
	}
	if q.Search == nil || *q.Search != "ana" || q.Verified == nil || *q.Verified {
		t.Errorf("search %v verified %v", q.Search, q.Verified)
	}
	if q.Before == nil || !q.Before.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("before = %v", q.Before)
	}
	if len(q.Types) != 2 || q.Types[1] != "b" || q.OrderBy != api.UserSortUpdatedAt || q.Role == nil || *q.Role != domain.RoleAdmin {
		t.Errorf("types %v orderBy %q role %v", q.Types, q.OrderBy, q.Role)
	}
	if q.Ignored != "" {
		t.Error("an untagged field was read")
	}
}

func TestDecodeQueryLeavesMissingAndEmptyUnset(t *testing.T) {
	var q queryFixture
	if err := decodeQuery(httptest.NewRequest("GET", "/x?search=&limit=", nil), &q); err != nil {
		t.Fatal(err)
	}
	if q.Search != nil || q.Limit != nil || q.Verified != nil || q.Role != nil || q.OrderBy != "" {
		t.Errorf("got %+v", q)
	}
}

func TestDecodeQueryRejectsMalformedValues(t *testing.T) {
	for query, message := range map[string]string{
		"limit=ten":                "limit must be a whole number",
		"limit=0":                  "limit must be at least 1",
		"verified=yes":             "verified must be true or false",
		"before=yesterday":         "before must be an RFC 3339 time",
		"orderBy=email":            "orderBy must be created_at or updated_at",
		"role=owner":               "role must be user or admin",
		"offset=1.5":               "offset must be a whole number",
		"verified=true&role=guest": "role must be user or admin",
	} {
		var q queryFixture
		err := decodeQuery(httptest.NewRequest("GET", "/x?"+query, nil), &q)
		var authErr *domain.AuthError
		if !errors.As(err, &authErr) || authErr.Code != domain.ErrInvalidInput.Code || authErr.Message != message {
			t.Errorf("%s: got %v, want invalid_input %q", query, err, message)
		}
	}
}

func TestOneOfListsValues(t *testing.T) {
	for values, want := range map[[3]string]string{
		{"a"}:           "a",
		{"a", "b"}:      "a or b",
		{"a", "b", "c"}: "a, b, or c",
	} {
		var list []string
		for _, v := range values {
			if v != "" {
				list = append(list, v)
			}
		}
		if got := oneOf(list); got != want {
			t.Errorf("oneOf(%v) = %q, want %q", list, got, want)
		}
	}
}

// Every sorted list rejects an orderBy or orderDirection it does not know,
// instead of quietly sorting some other way.
func TestListQueriesRejectUnknownSort(t *testing.T) {
	for name, newQuery := range map[string]func() any{
		"users":          func() any { return new(httpapi.ListUsersQuery) },
		"admin sessions": func() any { return new(httpapi.AdminListSessionsQuery) },
		"invites":        func() any { return new(httpapi.ListInvitesQuery) },
		"orgs":           func() any { return new(httpapi.ListOrgsQuery) },
		"org members":    func() any { return new(httpapi.ListOrgMembersQuery) },
		"org invites":    func() any { return new(httpapi.ListOrgInvitesQuery) },
		"admin orgs":     func() any { return new(httpapi.AdminListOrgsQuery) },
	} {
		for _, param := range []string{"orderBy=not_a_field", "orderDirection=sideways"} {
			t.Run(name+" "+param, func(t *testing.T) {
				r := httptest.NewRequest("GET", "/x?"+param, nil)
				if err := decodeQuery(r, newQuery()); !errors.Is(err, domain.ErrInvalidInput) {
					t.Fatalf("decodeQuery = %v, want invalid_input", err)
				}
			})
		}
	}
}

func TestDecodeQueryRequiresTaggedFields(t *testing.T) {
	var q httpapi.StatsRangeQuery
	r := httptest.NewRequest("GET", "/x?from=2026-01-01T00:00:00Z", nil)
	err := decodeQuery(r, &q)
	if !errors.Is(err, domain.ErrInvalidInput) || !strings.Contains(err.Error(), "to is required") {
		t.Fatalf("decodeQuery = %v, want to is required", err)
	}
}

func TestDecodeQueryAppliesDefaults(t *testing.T) {
	var q httpapi.ListOrgMembersQuery
	if err := decodeQuery(httptest.NewRequest("GET", "/x?orderBy=", nil), &q); err != nil {
		t.Fatal(err)
	}
	if q.OrderBy != api.OrgMemberSortJoinedAt || q.OrderDirection != api.SortAscending {
		t.Fatalf("defaults = (%q, %q), want (joined_at, asc)", q.OrderBy, q.OrderDirection)
	}
}
