package config

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/atb00ker/goauth/src/db/roles"
)

func TestMFARequiredRolesDefaults(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvProduction)
	t.Setenv("MFA_REQUIRED_ROLES", "")
	t.Setenv("MFA_ENCRYPTION_KEY", testMFAKey())

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, role := range []string{roles.User, roles.Manager, roles.Administrator} {
		if !cfg.MFARequiredForRole(role) {
			t.Fatalf("expected MFA required for %s in production", role)
		}
	}
}

func TestMFARequiredRolesLocalOptional(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_REQUIRED_ROLES", "")
	t.Setenv("MFA_ENCRYPTION_KEY", "")

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.MFARequiredRoles) != 0 {
		t.Fatalf("expected empty MFA roles in local, got %v", cfg.MFARequiredRoles)
	}
}

func TestMFAEncryptionKeyRequiredInProduction(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvProduction)
	t.Setenv("MFA_ENCRYPTION_KEY", "")

	if _, err := load(); err == nil {
		t.Fatal("expected error when MFA_ENCRYPTION_KEY missing in production")
	}
}

func TestSMTPRequiresFromWhenHostSet(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_FROM", "")

	if _, err := load(); err == nil {
		t.Fatal("expected error when SMTP_FROM missing with SMTP_HOST set")
	}
}

func TestSMTPLoadsWhenConfigured(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_FROM", "noreply@example.com")
	t.Setenv("SMTP_TLS_MODE", "starttls")

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.SMTPEnabled() {
		t.Fatal("expected SMTP enabled")
	}
	if cfg.SMTPPort != 587 {
		t.Fatalf("SMTP_PORT: got %d want 587", cfg.SMTPPort)
	}
}

func TestProductionRejectsCORSWildcard(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvProduction)
	t.Setenv("MFA_ENCRYPTION_KEY", testMFAKey())
	t.Setenv("CORS_ALLOW_ORIGINS", "*")
	t.Setenv("SMTP_HOST", "")
	if _, err := load(); err == nil {
		t.Fatal("expected error for CORS * in production")
	}
}

func TestProductionRejectsPostgresSSLDisable(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvProduction)
	t.Setenv("MFA_ENCRYPTION_KEY", testMFAKey())
	t.Setenv("CORS_ALLOW_ORIGINS", "")
	t.Setenv("SMTP_HOST", "")
	t.Setenv("POSTGRES_SSLMODE", "disable")
	if _, err := load(); err == nil {
		t.Fatal("expected error for POSTGRES_SSLMODE=disable in production")
	}
}

func TestLogLevelDefaultsToInfo(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("LOG_LEVEL", "")

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("LogLevel: got %q want info", cfg.LogLevel)
	}
}

func TestLogLevelRejectsInvalid(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("LOG_LEVEL", "trace")

	if _, err := load(); err == nil {
		t.Fatal("expected error for invalid LOG_LEVEL")
	}
}

func TestMFATOTPSkewDefaultsToOne(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("MFA_TOTP_SKEW", "")

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.MFATOTPSkew != 1 {
		t.Fatalf("MFATOTPSkew: got %d want 1", cfg.MFATOTPSkew)
	}
}

func TestMFATOTPSkewRejectsNegative(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("MFA_TOTP_SKEW", "-1")

	if _, err := load(); err == nil {
		t.Fatal("expected error for negative MFA_TOTP_SKEW")
	}
}

func TestMFATOTPSkewRejectsAboveMax(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("MFA_TOTP_SKEW", "11")

	if _, err := load(); err == nil {
		t.Fatal("expected error for MFA_TOTP_SKEW > 10")
	}
}

func testMFAKey() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(key)
}

func TestWebAuthnDefaultOriginsIncludeFrontendDev(t *testing.T) {
	t.Setenv("APP_ENV", AppEnvLocal)
	t.Setenv("MFA_ENCRYPTION_KEY", "")
	t.Setenv("WEBAUTHN_RP_ORIGINS", "")

	cfg, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want := []string{
		"http://localhost:3000",
		"http://127.0.0.1:3000",
		"http://localhost:8100",
		"http://127.0.0.1:8100",
	}
	if len(cfg.WebAuthnRPOrigins) != len(want) {
		t.Fatalf("expected %d origins, got %d: %v", len(want), len(cfg.WebAuthnRPOrigins), cfg.WebAuthnRPOrigins)
	}
	for i, origin := range want {
		if cfg.WebAuthnRPOrigins[i] != origin {
			t.Fatalf("origin[%d] = %q, want %q", i, cfg.WebAuthnRPOrigins[i], origin)
		}
	}
}

func TestMain(m *testing.M) {
	// Isolate tests from developer .env
	_ = os.Unsetenv("ENV_GOAUTH")
	_ = os.Setenv("POSTGRES_USER", "goauth")
	_ = os.Setenv("POSTGRES_PASSWORD", "goauth")
	_ = os.Setenv("POSTGRES_DATABASE", "goauth_test")
	_ = os.Setenv("POSTGRES_SSLMODE", "require")
	os.Exit(m.Run())
}
