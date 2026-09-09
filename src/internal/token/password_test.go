package token_test

import (
	"strings"
	"testing"

	"github.com/atb00ker/goauth/src/internal/config"
	"github.com/atb00ker/goauth/src/internal/token"
)

func TestHashPasswordUsesArgon2idTimeCost2(t *testing.T) {
	hash, err := token.HashPassword("password123")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.Contains(hash, ",t=2,") {
		t.Fatalf("expected t=2 in hash, got %s", hash)
	}
	ok, err := token.CheckPassword(hash, "password123")
	if err != nil || !ok {
		t.Fatalf("check failed: ok=%v err=%v", ok, err)
	}
}

func TestValidatePasswordLocalPermissive(t *testing.T) {
	if err := token.ValidatePassword("password123", config.AppEnvLocal); err != nil {
		t.Fatalf("local password: %v", err)
	}
	if err := token.ValidatePassword("short", config.AppEnvLocal); err == nil {
		t.Fatal("expected short local password to fail")
	}
}

func TestValidatePasswordProductionStrict(t *testing.T) {
	if err := token.ValidatePassword("password123", config.AppEnvProduction); err == nil {
		t.Fatal("expected production password without complexity to fail")
	}
	if err := token.ValidatePassword("Short1!abcdef", config.AppEnvProduction); err != nil {
		t.Fatalf("expected valid production password: %v", err)
	}
	if err := token.ValidatePassword("Short1!", config.AppEnvProduction); err == nil {
		t.Fatal("expected production password under 12 chars to fail")
	}
}
