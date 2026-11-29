package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// ParseMasterKey decodes a 64-char hex string into a 32-byte AES-256 key.
func ParseMasterKey(hexKey string) ([32]byte, error) {
	var key [32]byte
	if len(hexKey) != 64 {
		return key, fmt.Errorf("master key must be 64 hex characters (32 bytes), got length %d", len(hexKey))
	}
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return key, fmt.Errorf("invalid hex in master key: %w", err)
	}
	copy(key[:], b)
	return key, nil
}

// Seal encrypts plaintext using AES-256-GCM with masterKey and authenticated additional data (aad).
// The 12-byte random nonce is prepended to the returned ciphertext.
func Seal(masterKey [32]byte, plaintext []byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(masterKey[:])
	if err != nil {
		return nil, fmt.Errorf("cipher init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize()) // 12 bytes
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return sealed, nil
}

// Open decrypts ciphertext produced by Seal using masterKey and aad.
func Open(masterKey [32]byte, ciphertext []byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(masterKey[:])
	if err != nil {
		return nil, fmt.Errorf("cipher init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[:nonceSize]
	rawCiphertext := ciphertext[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, rawCiphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}
