package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func TestParseMasterKey(t *testing.T) {
	validHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	k, err := ParseMasterKey(validHex)
	if err != nil {
		t.Fatalf("unexpected error parsing valid key: %v", err)
	}
	if hex.EncodeToString(k[:]) != validHex {
		t.Fatalf("key mismatch: got %x want %s", k, validHex)
	}

	if _, err := ParseMasterKey("short"); err == nil {
		t.Fatal("expected error for short key")
	}
	if _, err := ParseMasterKey("zz" + validHex[2:]); err == nil {
		t.Fatal("expected error for non-hex chars")
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	var key [32]byte
	_, _ = rand.Read(key[:])

	plaintext := []byte("super-secret-tailscale-oauth-secret")
	aad := []byte("client_oauth_secret")

	ciphertext, err := Seal(key, plaintext, aad)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}

	decrypted, err := Open(key, ciphertext, aad)
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted %q != plaintext %q", decrypted, plaintext)
	}

	// Wrong key fails
	var wrongKey [32]byte
	_, _ = rand.Read(wrongKey[:])
	if _, err := Open(wrongKey, ciphertext, aad); err == nil {
		t.Fatal("expected error with wrong key, got nil")
	}

	// Wrong AAD fails
	if _, err := Open(key, ciphertext, []byte("wrong_column")); err == nil {
		t.Fatal("expected error with wrong aad, got nil")
	}

	// Too short ciphertext fails
	if _, err := Open(key, []byte("short"), aad); err == nil {
		t.Fatal("expected error with too short ciphertext, got nil")
	}
}
