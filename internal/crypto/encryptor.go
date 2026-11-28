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
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt verifies and decrypts base64-encoded ciphertext, trying the
// current key first and then each previous key.
func (e *Encryptor) Decrypt(encoded string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("encryptor: decode: %w", err)
	}
	pt, err := open(e.key, data)
	for _, key := range e.previous {
		if err == nil {
			break
		}
		pt, err = open(key, data)
	}
	if err != nil {
		return "", err
	}
	return pt, nil
}

func open(key, data []byte) (string, error) {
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
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("encryptor: decrypt: %w", err)
	}
	return string(pt), nil
}
