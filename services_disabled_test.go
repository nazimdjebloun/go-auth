package goauth

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/api"
	"github.com/nazimdjebloun/go-auth/domain"
)

// isDisabledCapability reports whether v is a generated stand-in for a
// capability whose feature is off.
func isDisabledCapability(v any) bool {
	return v != nil && strings.HasPrefix(reflect.TypeOf(v).Name(), "disabled")
}

// With every optional feature off, no capability field is nil and every method
// of every stand-in answers with its feature's error.
func TestDisabledCapabilitiesAnswerWithFeatureError(t *testing.T) {
	f := newAppHTTPFixture(t, false, false)
	cfg := f.a.cfg.clone()
	WithAppPermissions(AppPermissionsConfig{}).apply(&cfg)
	a, err := New(t.Context(), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAuth(t, a) })
	services, trusted, account := a.Services(), a.Trusted(), a.Account(api.Actor{UserID: "user", SessionID: "session"})
	for _, c := range []struct {
		name       string
		capability any
		want       error
	}{
		{"Services().Email", services.Email, domain.ErrEmailChangeDisabled},
		{"Services().OAuth", services.OAuth, domain.ErrOAuthDisabled},
		{"Services().Org", services.Org, domain.ErrOrganizationsDisabled},
		{"Services().AdminOrg", services.AdminOrg, domain.ErrOrganizationsDisabled},
		{"Services().OrgInvite", services.OrgInvite, domain.ErrOrganizationsDisabled},
		{"Services().AppPermissions", services.AppPermissions, domain.ErrAppPermissionsDisabled},
		{"Services().OrgPermissions", services.OrgPermissions, domain.ErrOrgPermissionsDisabled},
		{"Trusted().Email", trusted.Email, domain.ErrEmailChangeDisabled},
		{"Trusted().OAuth", trusted.OAuth, domain.ErrOAuthDisabled},
		{"Trusted().Org", trusted.Org, domain.ErrOrganizationsDisabled},
		{"Trusted().OrgInvite", trusted.OrgInvite, domain.ErrOrganizationsDisabled},
		{"Trusted().AppPermissions", trusted.AppPermissions, domain.ErrAppPermissionsDisabled},
		{"Trusted().OrgPermissions", trusted.OrgPermissions, domain.ErrOrgPermissionsDisabled},
		{"Account().Email", account.Email, domain.ErrEmailChangeDisabled},
		{"Account().OAuth", account.OAuth, domain.ErrOAuthDisabled},
		{"Account().Org", account.Org, domain.ErrOrganizationsDisabled},
		{"Account().OrgInvite", account.OrgInvite, domain.ErrOrganizationsDisabled},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !isDisabledCapability(c.capability) {
				t.Fatalf("%T is not a disabled stand-in", c.capability)
			}
			v := reflect.ValueOf(c.capability)
			errorType := reflect.TypeFor[error]()
			for i := range v.NumMethod() {
				method, typ := v.Method(i), v.Type().Method(i)
				in := make([]reflect.Value, method.Type().NumIn())
				for j := range in {
					in[j] = reflect.Zero(method.Type().In(j))
				}
				if len(in) > 0 && in[0].Type() == reflect.TypeFor[context.Context]() {
					in[0] = reflect.ValueOf(context.Background())
				}
				out := method.Call(in)
				last := method.Type().NumOut() - 1
				if last < 0 || method.Type().Out(last) != errorType {
					for _, value := range out {
						if !value.IsZero() {
							t.Errorf("%s.%s returned %v, want its zero value", c.name, typ.Name, value)
						}
					}
					continue
				}
				if err, _ := out[last].Interface().(error); !errors.Is(err, c.want) {
					t.Errorf("%s.%s error = %v, want %v", c.name, typ.Name, err, c.want)
				}
			}
		})
	}
}

func TestDisabledCapabilitiesAreGenerated(t *testing.T) {
	output, err := exec.CommandContext(t.Context(), "go", "run", "./internal/gendisabled", "-check").CombinedOutput()
	if err != nil {
		t.Fatalf("services_disabled.go is out of date; run go generate: %v\n%s", err, output)
	}
}
