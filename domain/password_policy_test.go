package domain

import (
	"strings"
	"testing"
)

func TestPasswordPolicy_DefaultMinLength(t *testing.T) {
	p := PasswordPolicy{}
	err := p.Validate("short")
	if err == nil {
		t.Fatal("expected error for password under default min length (8)")
	}
	ae, ok := err.(*AuthError)
	if !ok {
		t.Fatalf("expected *AuthError, got %T", err)
	}
	if ae.Code != "password_weak" {
		t.Errorf("expected password_weak, got %s", ae.Code)
	}
}

func TestPasswordPolicy_MaxLength_CharacterBoundary(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, MaxLength: 72}

	at := strings.Repeat("a", 72)
	if err := p.Validate(at); err != nil {
		t.Errorf("expected exactly 72 bytes to pass Validate, got %v", err)
	}

	over := strings.Repeat("a", 73)
	err := p.Validate(over)
	if err == nil {
		t.Fatal("expected error for a 73-byte password")
	}
	ae, ok := err.(*AuthError)
	if !ok {
		t.Fatalf("expected *AuthError, got %T", err)
	}
	if ae.Code != "password_weak" {
		t.Errorf("expected password_weak, got %s", ae.Code)
	}
}

// Character policy is independent of the selected algorithm's byte limit.
func TestPasswordPolicy_MaxLength_MultiByte(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, MaxLength: 72}
	// 25 "é" (2 bytes each in UTF-8) = 50 bytes, 25 runes — well under 128
	// characters, but combined with the ASCII prefix below it crosses 72
	// bytes while staying under 100 characters.
	password := strings.Repeat("a", 47) + strings.Repeat("é", 25) // 47 + 50 = 97 bytes, 72 runes
	if len([]rune(password)) >= 128 {
		t.Fatalf("test setup bug: password has %d runes, want under 128", len([]rune(password)))
	}
	if len(password) <= 72 {
		t.Fatal("test setup must exceed bcrypt's byte bound")
	}
	if err := p.Validate(password); err != nil {
		t.Fatalf("72 Unicode characters must fit this policy: %v", err)
	}
}

func TestPasswordPolicy_RequireUppercase(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, RequireUppercase: true}
	err := p.Validate("lowercase1")
	if err == nil {
		t.Fatal("expected error when uppercase required but missing")
	}
}

func TestPasswordPolicy_RequireDigit(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, RequireDigit: true}
	err := p.Validate("NoDigitsHere")
	if err == nil {
		t.Fatal("expected error when digit required but missing")
	}
}

func TestPasswordPolicy_RequireSpecial(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, RequireSpecial: true}
	err := p.Validate("NoSpecial1")
	if err == nil {
		t.Fatal("expected error when special char required but missing")
	}
}

func TestPasswordPolicy_RequiresLetter(t *testing.T) {
	p := PasswordPolicy{MinLength: 8, RequireLetter: true, RequireDigit: true}
	err := p.Validate("12345678")
	if err == nil {
		t.Fatal("expected error when no letter present")
	}
}

func TestPasswordPolicy_Valid(t *testing.T) {
	tests := []struct {
		name     string
		policy   PasswordPolicy
		password string
	}{
		{"minimal", PasswordPolicy{MinLength: 4}, "abcd"},
		{"uppercase", PasswordPolicy{MinLength: 4, RequireUppercase: true}, "Abcd"},
		{"digit", PasswordPolicy{MinLength: 4, RequireDigit: true}, "abc1"},
		{"special", PasswordPolicy{MinLength: 4, RequireSpecial: true}, "ab@d"},
		{"all", PasswordPolicy{MinLength: 8, RequireUppercase: true, RequireDigit: true, RequireSpecial: true}, "Abcdef1!"},
		{"unicode letter", PasswordPolicy{MinLength: 1, RequireDigit: true}, "é1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.policy.Validate(tt.password); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// An impossible policy is a server misconfiguration, not a weak password: no
// password the user could pick would pass, so it must not reach them as
// password_weak.
func TestPasswordPolicy_ImpossiblePolicyIsNotAWeakPassword(t *testing.T) {
	err := PasswordPolicy{MinLength: 20, MaxLength: 10}.Validate("any-password")
	if err == nil {
		t.Fatal("an impossible policy accepted a password")
	}
	if _, ok := err.(*AuthError); ok {
		t.Fatalf("got %v, want the ValidateConfig error", err)
	}
}
