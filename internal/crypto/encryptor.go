// Package crypto encrypts private authentication data with AES-GCM.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
)

// Encryptor encrypts and authenticates strings with AES-256-GCM.
type Encryptor struct {
	key      []byte
	previous [][]byte
}

// NewEncryptor returns an Encryptor for a 32-byte key. Encrypt always uses
// key; Decrypt also accepts ciphertext from each previous key, so data
// encrypted before a secret rotation stays readable while those keys are kept.
func NewEncryptor(key []byte, previous ...[]byte) (*Encryptor, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryptor: key must be 32 bytes for AES-256, got %d", len(key))
	}
	for _, p := range previous {
		if len(p) != 32 {
			return nil, fmt.Errorf("encryptor: previous key must be 32 bytes for AES-256, got %d", len(p))
		}
	}
	return &Encryptor{key: key, previous: previous}, nil
}

// Encrypt returns authenticated ciphertext encoded as base64.
func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	return e.EncryptBound(plaintext, "")
}

// EncryptBound is Encrypt with binding passed to GCM as additional
// authenticated data: the ciphertext opens only with DecryptBound and the
// same binding. Bind a stored value to the row it belongs to, so a
// ciphertext copied into another row does not decrypt there.
func (e *Encryptor) EncryptBound(plaintext, binding string) (string, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("encryptor: nonce: %w", err)
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), additionalData(binding))
	return base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt verifies and decrypts base64-encoded ciphertext, trying the
// current key first and then each previous key.
func (e *Encryptor) Decrypt(encoded string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("encryptor: decode: %w", err)
	}
	return e.open(data, nil)
}

// DecryptBound decrypts ciphertext from EncryptBound with the same binding.
//
// It also accepts ciphertext from Encrypt, which has no binding, so values
// stored before a caller moved to EncryptBound stay readable. A value
// written by EncryptBound never opens without its binding.
func (e *Encryptor) DecryptBound(encoded, binding string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("encryptor: decode: %w", err)
	}
	pt, err := e.open(data, additionalData(binding))
	if err != nil && binding != "" {
		pt, err = e.open(data, nil)
	}
	return pt, err
}

// additionalData maps an empty binding to nil, which GCM treats the same as
// an empty slice, so Encrypt and EncryptBound(plaintext, "") agree.
func additionalData(binding string) []byte {
	if binding == "" {
		return nil
	}
	return []byte(binding)
}

func (e *Encryptor) open(data, ad []byte) (string, error) {
	pt, err := open(e.key, data, ad)
	for _, key := range e.previous {
		if err == nil {
			break
		}
		pt, err = open(key, data, ad)
	}
	if err != nil {
		return "", err
	}
	return pt, nil
}

// Token kinds for ProviderTokenBinding.
const (
	ProviderAccessToken  = "access"
	ProviderRefreshToken = "refresh"
)

// ProviderTokenBinding is the binding for a stored OAuth provider token:
// which token (access or refresh) of which provider identity. NUL separates
// the parts, which none of them can contain in a way that shifts a boundary.
func ProviderTokenBinding(kind, provider, providerUserID string) string {
	return "goauth.provider-token.v1\x00" + kind + "\x00" + provider + "\x00" + providerUserID
}

func open(key, data, ad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return "", fmt.Errorf("encryptor: ciphertext too short")
	}
	nonce, ct := data[:ns], data[ns:]
	pt, err := gcm.Open(nil, nonce, ct, ad)
	if err != nil {
		return "", fmt.Errorf("encryptor: decrypt: %w", err)
	}
	return string(pt), nil
}
