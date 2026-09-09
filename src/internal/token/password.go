package token

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/atb00ker/goauth/src/internal/config"
	"golang.org/x/crypto/argon2"
)

const (
	devMinPasswordLen  = 8
	prodMinPasswordLen = 12
	maxPasswordLen     = 128
	argonTime          = 2
	argonMemory        = 64 * 1024
	argonThreads       = 4
	argonKeyLen        = 32
	argonSaltLen       = 16
)

var dummyPasswordHash string

func init() {
	h, err := HashPassword("goauth-timing-dummy")
	if err != nil {
		panic("init dummy password hash: " + err.Error())
	}
	dummyPasswordHash = h
}

// ValidatePassword checks password rules for the given APP_ENV.
// Local/dev: length only (8–128). Production: min 12 plus upper, lower, digit, and symbol.
func ValidatePassword(password string, appEnv string) error {
	n := utf8.RuneCountInString(password)
	minLen := devMinPasswordLen
	if appEnv == config.AppEnvProduction {
		minLen = prodMinPasswordLen
	}
	if n < minLen {
		if appEnv == config.AppEnvProduction {
			return fmt.Errorf("password must be at least %d characters", prodMinPasswordLen)
		}
		return fmt.Errorf("password must be at least %d characters", devMinPasswordLen)
	}
	if n > maxPasswordLen {
		return fmt.Errorf("password must be at most %d characters", maxPasswordLen)
	}
	if appEnv == config.AppEnvProduction {
		return validateProductionComplexity(password)
	}
	return nil
}

func validateProductionComplexity(password string) error {
	var upper, lower, digit, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		}
	}
	if !upper || !lower || !digit || !symbol {
		return errors.New("password must include uppercase, lowercase, digit, and symbol characters")
	}
	return nil
}

// RunDummyPasswordCheck performs a constant-time password check against a fixed hash.
func RunDummyPasswordCheck(password string) {
	_, _ = CheckPassword(dummyPasswordHash, password)
}

// HashPassword returns an argon2id encoded hash.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// CheckPassword verifies a password against an argon2id encoded hash.
func CheckPassword(encoded, password string) (bool, error) {
	parts := strings.Split(encoded, "$")
	// "", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("unsupported password hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, err
	}
	if version != argon2.Version {
		return false, fmt.Errorf("unsupported argon2 version %d", version)
	}

	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false, err
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}

	got := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
