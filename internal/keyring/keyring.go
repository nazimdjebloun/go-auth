// Package keyring derives the library's purpose-separated sub-keys — CSRF
// signing, OAuth token encryption, 2FA binding, OTP pepper, and the password
// pepper — from the configured root secrets via HKDF. Derivation is pure: the
// same secret yields the same keys on every instance and every boot, so
// rolling deploys never disagree about key material.
package keyring

import (
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Keys contains purpose-specific keys derived from the application secret.
type Keys struct {
	CSRF       []byte
	OAuthEnc   []byte
	TwoFactor  []byte
	OTPPepper  []byte
	RedisCache []byte
	RedisNames []byte

	// Previous holds the keys of the secret Current replaced during a planned
	// rotation: values signed or encrypted with them still verify, while new
	// ones use the keys above. Nil when no previous secret is configured.
	Previous *Keys
}

// Derive is pure: the same secret always yields the same keys, on every
// instance and every boot. It deliberately stamps no timestamps — a
// wall-clock-at-boot rotation marker here would disagree across instances
// during a rolling deploy (see SecurityConfig.SecretRotatedAt, which is
// operator-set precisely so every instance shares one value).
func Derive(secret []byte) Keys {
	return Keys{
		RedisCache: deriveKey(secret, []byte("goauth-redis-cache-encryption-v1")),
		RedisNames: deriveKey(secret, []byte("goauth-redis-key-names-v1")),
		CSRF:       deriveKey(secret, []byte("goauth-csrf-signing-v1")),
		OAuthEnc:   deriveKey(secret, []byte("goauth-oauth-encryption-v1")),
		TwoFactor:  deriveKey(secret, []byte("goauth-2fa-binding-v1")),
		OTPPepper:  deriveKey(secret, []byte("goauth-otp-pepper-v1")),
	}
}

// DerivePasswordPepper derives the HMAC key used by the optional password
// pepper feature. Its input is independent from the application secret used
// by Derive, so rotating WithSecret does not invalidate password hashes.
func DerivePasswordPepper(secret []byte) []byte {
	return deriveKey(secret, []byte("goauth-password-pepper-v1"))
}

func deriveKey(secret, info []byte) []byte {
	h := hkdf.New(sha256.New, secret, []byte("goauth-v1"), info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		panic("goauth: hkdf key derivation failed: " + err.Error())
	}
	return key
}
