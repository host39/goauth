package mfa_test

import (
	"testing"

	"github.com/atb00ker/goauth/src/internal/mfa"
	"github.com/atb00ker/goauth/src/internal/recovery"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := mfa.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	ciphertext, nonce, err := enc.Encrypt([]byte("super-secret"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	plain, err := enc.Decrypt(ciphertext, nonce)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(plain) != "super-secret" {
		t.Fatalf("got %q", plain)
	}
}

func TestRecoveryCodeHashUnique(t *testing.T) {
	plain, hashes, err := mfa.GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(plain) != 10 || len(hashes) != 10 {
		t.Fatalf("expected 10 codes, got %d/%d", len(plain), len(hashes))
	}
	seen := make(map[string]struct{})
	for _, h := range hashes {
		if _, ok := seen[h]; ok {
			t.Fatal("duplicate hash")
		}
		seen[h] = struct{}{}
	}
	if recovery.HashSecret(plain[0]) != hashes[0] {
		t.Fatal("hash mismatch")
	}
}

func TestLockoutThreshold(t *testing.T) {
	l := mfa.Lockout{MaxFailures: 3, LockoutTTL: 0}
	count, locked := l.RecordFailure(0)
	if count != 1 || locked != nil {
		t.Fatalf("first failure: count=%d locked=%v", count, locked)
	}
	count, locked = l.RecordFailure(2)
	if count != 3 || locked == nil {
		t.Fatalf("third failure should lock: count=%d locked=%v", count, locked)
	}
}
