package srp

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"

	"golang.org/x/crypto/argon2"
)

const (
	srpSaltLen      = 16
	srpArgonMemory  = 64 * 1024
	srpArgonTime    = 2
	srpArgonThreads = 1
	srpArgonKeyLen  = 32
)

// NewSalt returns a random SRP salt (base64url).
func NewSalt() (string, error) {
	salt := make([]byte, srpSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return encodeBytes(salt), nil
}

// DeriveVerifier computes the SRP verifier from password and salt (base64url).
func DeriveVerifier(password, saltB64 string) (string, error) {
	salt, err := decodeBytes(saltB64)
	if err != nil {
		return "", err
	}
	x, err := deriveX(password, salt)
	if err != nil {
		return "", err
	}
	n, g, _ := group()
	v := new(big.Int).Exp(g, x, n)
	return encodeInt(v), nil
}

func deriveX(password string, salt []byte) (*big.Int, error) {
	xBytes := argon2.IDKey(
		[]byte(password),
		salt,
		srpArgonTime,
		srpArgonMemory,
		srpArgonThreads,
		srpArgonKeyLen,
	)
	return hashToInt(xBytes), nil
}

// DummyVerifier is a fixed verifier used for unknown usernames (timing-safe path).
func DummyVerifier() string {
	n, g, _ := group()
	// Fixed exponent 2 — not tied to any real password.
	v := new(big.Int).Exp(g, big.NewInt(2), n)
	return encodeInt(v)
}

// DummySalt returns a fixed salt for unknown username responses.
func DummySalt() string {
	return encodeBytes(make([]byte, srpSaltLen))
}

// VerifySaltFormat validates a stored SRP salt encoding.
func VerifySaltFormat(saltB64 string) error {
	raw, err := decodeBytes(saltB64)
	if err != nil {
		return err
	}
	if len(raw) != srpSaltLen {
		return fmt.Errorf("srp salt must be %d bytes", srpSaltLen)
	}
	return nil
}

func hashParts(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
