package goauth

import (
	"context"
	"strings"
	"testing"

	"github.com/nazimdjebloun/go-auth/port"
)

// mockProvider implements port.OAuthProvider for testing.
type mockProvider struct {
	name string
}

func (m *mockProvider) Name() string { return m.name }
func (m *mockProvider) AuthURL(state string, _ string) string {
	return "https://auth.example.com/" + state
}
func (m *mockProvider) Exchange(_ context.Context, _ string, _ string) (*port.OAuthProfile, error) {
	return &port.OAuthProfile{Provider: m.name, ProviderUserID: "1", Email: "test@example.com", EmailVerified: true}, nil
}

func TestWithProvider_Nil(t *testing.T) {
	var cfg Config
	WithProvider(nil).apply(&cfg)
	if len(cfg.providers) != 1 {
		t.Fatal("expected 1 provider (nil) in slice")
	}
	if cfg.providers[0] != nil {
		t.Fatal("expected nil provider in slice")
	}
}

func TestWithProvider_EmptyName(t *testing.T) {
	var cfg Config
	WithProvider(&mockProvider{name: ""}).apply(&cfg)
	if len(cfg.providers) != 1 {
		t.Fatal("expected 1 provider in slice")
	}
}

func TestWithProvider_Valid(t *testing.T) {
	var cfg Config
	WithProvider(&mockProvider{name: "test"}).apply(&cfg)
	if len(cfg.providers) != 1 {
		t.Fatal("expected 1 provider")
	}
	if cfg.providers[0].Name() != "test" {
		t.Errorf("expected name 'test', got %q", cfg.providers[0].Name())
	}
}

func TestWithProvider_Multiple(t *testing.T) {
	var cfg Config
	WithProvider(&mockProvider{name: "a"}).apply(&cfg)
	WithProvider(&mockProvider{name: "b"}).apply(&cfg)
	WithProvider(&mockProvider{name: "c"}).apply(&cfg)
	if len(cfg.providers) != 3 {
		t.Fatalf("expected 3 providers, got %d", len(cfg.providers))
	}
	names := map[string]bool{}
	for _, p := range cfg.providers {
		names[p.Name()] = true
	}
	for _, n := range []string{"a", "b", "c"} {
		if !names[n] {
			t.Errorf("missing provider %q", n)
		}
	}
}

func TestNewConfig_WithProvider(t *testing.T) {
	opts := validConfigOpts()
	opts = append(opts, WithProvider(&mockProvider{name: "mock"}))
	cfg, err := NewConfig(opts...)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.providers) != 1 {
		t.Fatalf("expected 1 provider, got %d", len(cfg.providers))
	}
	if cfg.providers[0].Name() != "mock" {
		t.Errorf("expected name 'mock', got %q", cfg.providers[0].Name())
	}
}

// The provider name is the {provider} segment of every OAuth route, so a name
// that cannot be one segment, or that a fixed route shadows, never routes.
func TestNewConfig_RejectsProviderNamesThatCannotRoute(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"providers", `Providers[0].Name: "providers" is reserved; GET /auth/oauth/providers lists the providers`},
		{"acme/sso", `Providers[0].Name: "acme/sso" contains a slash`},
		{"..", `Providers[0].Name: ".." is a dot segment`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewConfig(append(validConfigOpts(), WithProvider(&mockProvider{name: tc.name}))...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("provider %q: err = %v, want %q", tc.name, err, tc.want)
			}
		})
	}
	// Names that share a segment with fixed OAuth routes but are never
	// shadowed by them still work, as do ordinary names.
	for _, name := range []string{"invite", "google", "microsoft-entra", "Acme_SSO.v2"} {
		if _, err := NewConfig(append(validConfigOpts(), WithProvider(&mockProvider{name: name}))...); err != nil {
			t.Errorf("provider %q rejected: %v", name, err)
		}
	}
}
