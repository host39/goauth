package mfa

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/atb00ker/goauth/src/internal/recovery"
)

const recoveryCodeCount = 10

// GenerateRecoveryCodes returns plaintext codes and their SHA-256 hex hashes.
func GenerateRecoveryCodes() (plain []string, hashes []string, err error) {
	plain = make([]string, 0, recoveryCodeCount)
	hashes = make([]string, 0, recoveryCodeCount)
	for i := 0; i < recoveryCodeCount; i++ {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		code := recovery.FormatDashedCode(base64.RawURLEncoding.EncodeToString(buf))
		plain = append(plain, code)
		hashes = append(hashes, recovery.HashSecret(code))
	}
	return plain, hashes, nil
}
