package goauth

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// changeAfterValidation changes a Config that NewConfig already validated.
// Option is opaque, so only package code can do this; tests use it to prove
// that New and Describe still check the config they are given rather than
// trusting NewConfig's earlier verdict.
func changeAfterValidation(cfg *Config, opts ...Option) {
	for _, opt := range opts {
		opt.apply(cfg)
	}
}

// Applying an option to a validated config used to compile, so a config that
// passed NewConfig could still change before New. Option is a struct now; if
// it becomes a function type again, WithX(...)(cfg) compiles again.
func TestOptionCannotBeAppliedOutsideNewConfig(t *testing.T) {
	typ := reflect.TypeFor[Option]()
	if typ.Kind() != reflect.Struct {
		t.Fatalf("Option is a %s; it must stay opaque so options cannot change a validated Config", typ.Kind())
	}
	for i := range typ.NumField() {
		if typ.Field(i).IsExported() {
			t.Fatalf("Option exports field %s", typ.Field(i).Name)
		}
	}
	if _, err := NewConfig(append(validConfigOpts(), Option{})...); err != nil {
		t.Fatalf("the zero Option must configure nothing: %v", err)
	}
}

func TestNewRevalidatesAChangedConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		option Option
		want   string
	}{
		{"empty root secret", WithSecret(Secret{Current: ""}), "Secret: required"},
		{"short root secret", WithSecret(Secret{Current: "too short"}), "Secret: must be at least 32 bytes"},
		{"wildcard browser origin", WithBrowser(BrowserConfig{AllowedOrigins: []string{"*"}}), "Browser.AllowedOrigins[0]:"},
		{"negative session lifetime", WithSession(SessionConfig{TTL: -time.Second}), "Session.TTL:"},
		{"empty password pepper", WithPasswordHashing(PasswordHashingConfig{Pepper: PasswordPepperConfig{CurrentVersion: 1, Keys: map[uint32]string{1: ""}}}),
			"PasswordHashing.Pepper.Keys[1]: key version 1 must be at least 32 bytes"},
		{"negative password concurrency", WithPasswordHashing(PasswordHashingConfig{Concurrency: -1}), "PasswordHashing.Concurrency"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := NewConfig(validConfigOpts()...)
			if err != nil {
				t.Fatal(err)
			}
			changeAfterValidation(cfg, tc.option)
			auth, err := New(t.Context(), cfg)
			if auth != nil {
				closeAuth(t, auth)
				t.Fatal("New accepted a config changed after validation")
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPrepareConfigResolvesAChangedConfigWithoutMutatingCaller(t *testing.T) {
	cfg, err := NewConfig(validConfigOpts()...)
	if err != nil {
		t.Fatal(err)
	}
	grace := 2 * time.Second
	changeAfterValidation(cfg, WithSession(SessionConfig{GraceWindow: &grace}))
	prepared, _, err := prepareConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.session.TTL <= 0 || prepared.resolved.graceWindow != grace {
		t.Fatalf("changed session section was not defaulted/resolved: %+v", prepared.session)
	}
	if cfg.session.TTL != 0 {
		t.Fatal("startup defaulting mutated the caller config")
	}
}
