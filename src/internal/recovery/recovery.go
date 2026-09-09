package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
)

const (
	KindPasswordReset = "password_reset"
	KindAdvanced      = "advanced"
)

// NormalizeSecret uppercases and strips dashes/whitespace for hashing comparison.
func NormalizeSecret(secret string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), "-", ""))
}

// FormatDashedCode formats a raw token into groups of four characters.
func FormatDashedCode(raw string) string {
	raw = strings.ToUpper(strings.TrimRight(raw, "="))
	if len(raw) < 16 {
		return raw
	}
	return raw[:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
}

// HashSecret returns SHA-256 hex of a normalized secret.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(NormalizeSecret(secret)))
	return fmt.Sprintf("%x", sum[:])
}

// GenerateToken returns a URL-safe single-use token.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidateEmail checks basic email syntax.
func ValidateEmail(email string) error {
	email = strings.TrimSpace(email)
	if email == "" {
		return fmt.Errorf("email required")
	}
	if len(email) > 254 {
		return fmt.Errorf("email too long")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return fmt.Errorf("invalid email")
	}
	if addr.Address != email && strings.ToLower(addr.Address) != strings.ToLower(email) {
		return fmt.Errorf("invalid email")
	}
	return nil
}
