package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptBound_OpensOnlyWithItsBinding(t *testing.T) {
	e := newTestEncryptor(t)
	rowA := ProviderTokenBinding(ProviderAccessToken, "github", "1001")
	ct, err := e.EncryptBound("secret-token", rowA)
	if err != nil {
		t.Fatal(err)
	}

	if pt, err := e.DecryptBound(ct, rowA); err != nil || pt != "secret-token" {
		t.Fatalf("DecryptBound with its binding = %q, %v", pt, err)
	}
	for name, other := range map[string]string{
		"other user":     ProviderTokenBinding(ProviderAccessToken, "github", "1002"),
		"other provider": ProviderTokenBinding(ProviderAccessToken, "google", "1001"),
		"other kind":     ProviderTokenBinding(ProviderRefreshToken, "github", "1001"),
	} {
		if pt, err := e.DecryptBound(ct, other); err == nil {
			t.Errorf("%s: DecryptBound opened another row's ciphertext as %q", name, pt)
		}
	}
	if pt, err := e.Decrypt(ct); err == nil {
		t.Errorf("Decrypt without the binding opened it as %q", pt)
	}
}

// Rows written before tokens were bound must stay readable.
func TestDecryptBound_ReadsUnboundCiphertext(t *testing.T) {
	e := newTestEncryptor(t)
	legacy, err := e.Encrypt("legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := e.DecryptBound(legacy, ProviderTokenBinding(ProviderAccessToken, "github", "1001")); err != nil || pt != "legacy-token" {
		t.Fatalf("DecryptBound of unbound ciphertext = %q, %v", pt, err)
	}
}

func TestDecryptBound_PreviousKey(t *testing.T) {
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	before, err := NewEncryptor(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	binding := ProviderTokenBinding(ProviderRefreshToken, "github", "1001")
	ct, err := before.EncryptBound("refresh", binding)
	if err != nil {
		t.Fatal(err)
	}
	rotating, err := NewEncryptor(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rotating.DecryptBound(ct, binding); err != nil || pt != "refresh" {
		t.Fatalf("DecryptBound under the previous key = %q, %v", pt, err)
	}
}

func TestProviderTokenBindingSeparatesParts(t *testing.T) {
	if ProviderTokenBinding(ProviderAccessToken, "git", "hub1") == ProviderTokenBinding(ProviderAccessToken, "gith", "ub1") {
		t.Fatal("bindings for different provider/user splits collide")
	}
}
